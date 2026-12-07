#!/usr/bin/env bun
/**
 * ScanRun — the local nightly security scan. Runs the scanners you enable against the targets you list in
 * USER/SECURITY/SCANNERS/scanners.json and writes the scanner ledger Achilles already reads
 * (USER/SECURITY/ACHILLES/scanner-findings.jsonl, the ScannerFinding shape in AchillesSync.ts).
 *
 *   bun ScanRun.ts run [--json] [--only a,b]   scan now and merge the findings into the ledger
 *   bun ScanRun.ts status [--json]             what the last run did: each scanner ran, skipped, unavailable or failed, and why
 *
 * Each scanner is one adapter file in LIFEOS/TOOLS/scanners/ (shipped) or USER/SECURITY/SCANNERS/adapters/
 * (yours); see scanners/types.ts. Contract and setup: LIFEOS/DOCUMENTATION/Achilles/AchillesSystem.md,
 * Local nightly scanner.
 *
 * Environment (for tests): SCANRUN_HOME moves the config, last-run record and user adapters;
 * SCANRUN_ADAPTER_DIR moves the user adapters folder; SCANRUN_SHIPPED_ADAPTER_DIR moves the shipped one;
 * ACHILLES_SCANNER_LEDGER_PATH moves the ledger.
 *
 * @version 1.0.0
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseScannerLedger, scannerLedgerPath, type ScannerFinding } from "./AchillesSync";
import { expandPath, lifeosPath } from "./Paths";
import { defaultExec, defaultWhich, type ExecFn, type RawFinding, type ScanContext, type ScannerAdapter, type Target, type TargetKind } from "./scanners/types";

export type { RawFinding, ScannerAdapter, Target } from "./scanners/types";

const SEVERITIES = ["critical", "high", "medium", "low"] as const;
const ADAPTER_NAME = /^[a-z0-9][a-z0-9-]*$/;
/** A finding seen again within this long of its last sighting is the same night: evidence refreshes, the count does not. */
export const MIN_RERUN_GAP_MS = 6 * 3_600_000;
/** Resolved findings stay in the ledger this long so the Achilles sync can close its entry, then they are dropped. */
export const RESOLVED_KEEP_DAYS = 30;
const STALE_AFTER_MS = 36 * 3_600_000;
const DEFAULT_SCANNER_DEADLINE_MIN = 90;

// ---------- locations ----------

export const scanRunHome = (): string => process.env.SCANRUN_HOME || lifeosPath("USER/SECURITY/SCANNERS");
export const configPath = (): string => join(scanRunHome(), "scanners.json");
export const lastRunPath = (): string => join(scanRunHome(), "last-run.json");
export const userAdapterDir = (): string => process.env.SCANRUN_ADAPTER_DIR || join(scanRunHome(), "adapters");
export const shippedAdapterDir = (): string => process.env.SCANRUN_SHIPPED_ADAPTER_DIR || join(import.meta.dir, "scanners");

// ---------- config ----------

export interface ScannerEntry { enabled?: boolean; [option: string]: unknown }
export interface ScanConfig { targets: Target[]; scanners: Record<string, ScannerEntry> }

/** Parses scanners.json. Anything malformed throws one error naming the file, so a typo never becomes a silent no-op. */
export function parseConfig(text: string, path: string): ScanConfig {
  const at = `scanner config ${path}`;
  let doc: unknown;
  try { doc = JSON.parse(text); } catch (err) { throw new Error(`${at}: not valid JSON (${(err as Error).message})`); }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new Error(`${at}: must be a JSON object`);
  const d = doc as Record<string, unknown>;
  if (!Array.isArray(d.targets)) throw new Error(`${at}: targets must be a list`);
  const seen = new Set<string>();
  const targets: Target[] = [];
  d.targets.forEach((raw, i) => {
    const t = raw as Record<string, unknown>;
    if (!t || typeof t !== "object" || (t.kind !== "url" && t.kind !== "repo") || typeof t.value !== "string" || !t.value.trim()) {
      throw new Error(`${at}: targets[${i}] must be {"kind": "url" or "repo", "value": "<non-empty string>"}`);
    }
    const value = t.value.trim();
    if (t.kind === "url") {
      let u: URL;
      try { u = new URL(value); } catch { throw new Error(`${at}: targets[${i}] is not a URL: ${value}`); }
      if ((u.protocol !== "http:" && u.protocol !== "https:") || !u.hostname) throw new Error(`${at}: targets[${i}] must be an http or https URL: ${value}`);
      if (u.username || u.password) throw new Error(`${at}: targets[${i}] must not carry credentials in the URL`);
    }
    const key = `${t.kind}:${value}`;
    if (seen.has(key)) return;
    seen.add(key);
    targets.push({ kind: t.kind as TargetKind, value, ...(t.kind === "repo" ? { path: resolve(expandPath(value)) } : {}) });
  });
  const scanners: Record<string, ScannerEntry> = {};
  if (d.scanners !== undefined) {
    if (!d.scanners || typeof d.scanners !== "object" || Array.isArray(d.scanners)) throw new Error(`${at}: scanners must be an object of name to options`);
    for (const [name, entry] of Object.entries(d.scanners as Record<string, unknown>)) {
      if (name.startsWith("_")) continue;
      if (!ADAPTER_NAME.test(name)) throw new Error(`${at}: scanner name "${name}" must be lowercase letters, digits and hyphens`);
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) throw new Error(`${at}: scanners.${name} must be an object`);
      scanners[name] = entry as ScannerEntry;
    }
  }
  return { targets, scanners };
}

export function loadConfig(path: string = configPath()): ScanConfig {
  let text: string;
  try { text = readFileSync(path, "utf8"); } catch (err) {
    throw new Error(`scanner config ${path}: unreadable (${(err as NodeJS.ErrnoException).code ?? String(err)}). Copy the template USER/SECURITY/SCANNERS/scanners.json there and list your targets.`);
  }
  return parseConfig(text, path);
}

// ---------- adapter loading ----------

export interface LoadedAdapter { adapter: ScannerAdapter; source: "shipped" | "user"; file: string }
export interface AdapterLoad { adapters: Map<string, LoadedAdapter>; errors: Array<{ file: string; error: string }> }

/** What is wrong with a module's default export as an adapter, or null. */
export function adapterProblem(a: unknown): string | null {
  if (!a || typeof a !== "object") return "default export is not an adapter object";
  const x = a as Record<string, unknown>;
  if (typeof x.name !== "string" || !ADAPTER_NAME.test(x.name)) return "name must be lowercase letters, digits and hyphens";
  if (typeof x.description !== "string" || !x.description) return "description must be a non-empty string";
  if (!Array.isArray(x.kinds) || !x.kinds.length || !x.kinds.every((k) => k === "url" || k === "repo")) return 'kinds must be a non-empty list of "url" and "repo"';
  if (typeof x.run !== "function") return "run must be a function";
  return null;
}

const isAdapterFile = (f: string): boolean => f.endsWith(".ts") && !f.endsWith(".test.ts") && !f.endsWith(".d.ts") && f !== "types.ts" && !f.startsWith("_") && !f.startsWith(".");

/** Loads every adapter file in the shipped folder, then the user folder. A shipped name wins a clash; a file that fails to load is skipped and reported. */
export async function loadAdapters(shippedDir: string = shippedAdapterDir(), userDir: string = userAdapterDir()): Promise<AdapterLoad> {
  const adapters = new Map<string, LoadedAdapter>();
  const errors: AdapterLoad["errors"] = [];
  for (const [dir, source] of [[shippedDir, "shipped"], [userDir, "user"]] as const) {
    if (!existsSync(dir)) continue;
    for (const f of readdirSync(dir).filter(isAdapterFile).sort()) {
      const file = join(dir, f);
      try {
        const mod = (await import(pathToFileURL(file).href)) as { default?: unknown };
        const problem = adapterProblem(mod.default);
        if (problem) { errors.push({ file, error: problem }); continue; }
        const adapter = mod.default as ScannerAdapter;
        const existing = adapters.get(adapter.name);
        if (existing) { errors.push({ file, error: `name "${adapter.name}" is already taken by the ${existing.source} adapter ${existing.file}; the ${existing.source} one is used` }); continue; }
        adapters.set(adapter.name, { adapter, source, file });
      } catch (err) {
        errors.push({ file, error: `failed to load: ${(err as Error).message.split("\n")[0]}` });
      }
    }
  }
  return { adapters, errors };
}

// ---------- findings: safety filter ----------

const oneLine = (s: string, max: number): string => s.replace(/\s+/g, " ").trim().slice(0, max);

export type AcceptedFinding = Pick<ScannerFinding, "key" | "target" | "category" | "check" | "severity" | "evidence">;

/**
 * The runner's own gate on what an adapter returns, whatever the adapter is. A finding counts only if its target
 * is one the user listed for a kind the adapter handles and its severity is one of the four. The check is prefixed
 * with the adapter's name, which is how the ledger remembers which scanner owns a finding.
 */
export function acceptFindings(adapter: ScannerAdapter, raw: RawFinding[], targets: Target[]): { accepted: AcceptedFinding[]; dropped: { unlisted: number; invalid: number } } {
  const listed = new Set(targets.filter((t) => adapter.kinds.includes(t.kind)).map((t) => t.value));
  const byKey = new Map<string, AcceptedFinding>();
  const dropped = { unlisted: 0, invalid: 0 };
  for (const r of raw) {
    if (!r || typeof r.target !== "string" || !listed.has(r.target)) { dropped.unlisted++; continue; }
    const severity = typeof r.severity === "string" ? r.severity.toLowerCase() : "";
    const category = typeof r.category === "string" ? r.category.replace(/\|/g, "/").trim() : "";
    const bare = typeof r.check === "string" ? r.check.replace(/\|/g, "/").trim() : "";
    if (!(SEVERITIES as readonly string[]).includes(severity) || !category || !bare) { dropped.invalid++; continue; }
    const check = bare.startsWith(`${adapter.name}/`) ? bare : `${adapter.name}/${bare}`;
    const key = `${r.target}|${category}|${check}`;
    const evidence = oneLine(typeof r.evidence === "string" ? r.evidence : "", 500);
    const prior = byKey.get(key);
    if (!prior || SEVERITIES.indexOf(severity as (typeof SEVERITIES)[number]) < SEVERITIES.indexOf(prior.severity as (typeof SEVERITIES)[number])) {
      byKey.set(key, { key, target: r.target, category, check, severity, evidence });
    }
  }
  return { accepted: [...byKey.values()], dropped };
}

// ---------- ledger merge ----------

export interface ScannerOutcome { scanner: string; findings: AcceptedFinding[]; covered: Set<string> }
export interface MergeStats { opened: number; updated: number; resolved: number; pruned: number; resolvedBy: Record<string, number> }

export const ownerOf = (f: Pick<ScannerFinding, "check">): string => f.check.split("/")[0]!;

/**
 * Pure: last night's ledger plus the scanners that ran tonight, to the new ledger. Only scanners that ran are
 * passed in, so a finding whose scanner did not run is never touched. A finding resolves only when its scanner
 * ran and covered its target.
 */
export function mergeLedger(prev: ScannerFinding[], outcomes: ScannerOutcome[], now: Date): { ledger: ScannerFinding[]; stats: MergeStats } {
  const nowIso = now.toISOString();
  const ran = new Map(outcomes.map((o) => [o.scanner, o]));
  const tonight = new Map<string, AcceptedFinding>();
  for (const o of outcomes) for (const f of o.findings) tonight.set(f.key, f);
  const stats: MergeStats = { opened: 0, updated: 0, resolved: 0, pruned: 0, resolvedBy: {} };
  const handled = new Set<string>();
  const out: ScannerFinding[] = prev.map((r) => ({ ...r }));

  for (const r of out) {
    if (r.resolved_at) continue;
    const owner = ran.get(ownerOf(r));
    if (!owner) continue;
    const f = tonight.get(r.key);
    if (f) {
      handled.add(r.key);
      r.severity = f.severity;
      r.evidence = f.evidence;
      if (now.getTime() - Date.parse(r.last_seen) >= MIN_RERUN_GAP_MS) { r.seen_count += 1; r.last_seen = nowIso; stats.updated++; }
    } else if (owner.covered.has(r.target)) {
      r.resolved_at = nowIso;
      r.resolved_reason = "pass";
      stats.resolved++;
      stats.resolvedBy[owner.scanner] = (stats.resolvedBy[owner.scanner] ?? 0) + 1;
    }
  }
  for (const f of tonight.values()) {
    if (handled.has(f.key)) continue;
    out.push({ key: f.key, target: f.target, category: f.category, check: f.check, severity: f.severity, evidence: f.evidence, first_seen: nowIso, last_seen: nowIso, seen_count: 1, resolved_at: null });
    stats.opened++;
  }
  const cutoff = now.getTime() - RESOLVED_KEEP_DAYS * 86_400_000;
  const kept = out.filter((r) => !r.resolved_at || Date.parse(r.resolved_at) >= cutoff);
  stats.pruned = out.length - kept.length;
  return { ledger: kept, stats };
}

// ---------- atomic writes ----------

export interface FsIo { writeFileSync: typeof writeFileSync; renameSync: typeof renameSync; unlinkSync: typeof unlinkSync; mkdirSync: typeof mkdirSync }
const realIo: FsIo = { writeFileSync, renameSync, unlinkSync, mkdirSync };

/** Writes a temp file beside the target, then renames it over the target, so a reader or a crash never sees a half-written file. */
export function writeAtomic(path: string, text: string, io: FsIo = realIo): void {
  io.mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  try {
    io.writeFileSync(tmp, text);
    io.renameSync(tmp, path);
  } catch (err) {
    try { io.unlinkSync(tmp); } catch { /* nothing to clean up */ }
    throw err;
  }
}

export const ledgerText = (ledger: ScannerFinding[]): string => ledger.map((f) => JSON.stringify(f)).join("\n") + (ledger.length ? "\n" : "");

// ---------- the run ----------

export type ScannerStatus = "ran" | "skipped" | "unavailable" | "failed";
export interface ScannerRecord { name: string; enabled: boolean; status: ScannerStatus; reason?: string; findings: number; resolved: number; dropped: number; notes: string[]; duration_ms: number }
export interface RunRecord {
  outcome: "no-targets" | "ran" | "nothing-ran";
  started: string;
  finished: string;
  config: string;
  ledger: string;
  ledger_written: boolean;
  targets: { url: number; repo: number };
  scanners: ScannerRecord[];
  adapter_errors: Array<{ file: string; error: string }>;
  totals?: { opened: number; updated: number; resolved: number; pruned: number; open: number };
  error?: string;
}

export interface RunDeps {
  now?: () => Date;
  exec?: ExecFn;
  which?: (bin: string) => string | null;
  io?: FsIo;
  only?: string[];
}

function withDeadline<T>(p: Promise<T>, minutes: number, what: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  const limit = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`${what} exceeded ${minutes} minutes`)), minutes * 60_000); });
  return Promise.race([p, limit]).finally(() => clearTimeout(timer));
}

export async function runScan(deps: RunDeps = {}): Promise<RunRecord> {
  const now = deps.now ?? (() => new Date());
  const io = deps.io ?? realIo;
  const started = now();
  const cfgPath = configPath();
  const ledger = scannerLedgerPath();
  const cfg = loadConfig(cfgPath);
  const load = await loadAdapters();
  const counts = { url: cfg.targets.filter((t) => t.kind === "url").length, repo: cfg.targets.filter((t) => t.kind === "repo").length };
  const record: RunRecord = { outcome: "nothing-ran", started: started.toISOString(), finished: "", config: cfgPath, ledger, ledger_written: false, targets: counts, scanners: [], adapter_errors: load.errors };
  const entries = Object.entries(cfg.scanners).filter(([name]) => !deps.only || deps.only.includes(name));

  const finish = (): RunRecord => {
    record.finished = now().toISOString();
    try { writeAtomic(lastRunPath(), JSON.stringify(record, null, 2) + "\n", io); } catch (err) { console.error(`[scanrun] could not write ${lastRunPath()}: ${(err as Error).message}`); }
    return record;
  };

  if (!cfg.targets.length) {
    record.outcome = "no-targets";
    for (const [name, entry] of entries) record.scanners.push({ name, enabled: entry.enabled !== false, status: "skipped", reason: entry.enabled === false ? "disabled in scanners.json" : "no targets configured", findings: 0, resolved: 0, dropped: 0, notes: [], duration_ms: 0 });
    return finish();
  }

  // A ledger that does not parse is never overwritten: the scan stops and names the file and line.
  let prev: ScannerFinding[] = [];
  if (existsSync(ledger)) {
    try { prev = parseScannerLedger(readFileSync(ledger, "utf8"), ledger); } catch (err) {
      record.error = (err as Error).message;
      return finish();
    }
  }

  const outcomes: ScannerOutcome[] = [];
  const perScanner = new Map<string, ScannerRecord>();
  for (const [name, entry] of entries) {
    const rec: ScannerRecord = { name, enabled: entry.enabled !== false, status: "skipped", findings: 0, resolved: 0, dropped: 0, notes: [], duration_ms: 0 };
    record.scanners.push(rec);
    perScanner.set(name, rec);
    if (!rec.enabled) { rec.reason = "disabled in scanners.json"; continue; }
    const loaded = load.adapters.get(name);
    if (!loaded) { rec.reason = `no adapter named "${name}" (looked in ${shippedAdapterDir()} and ${userAdapterDir()})`; continue; }
    const targets = cfg.targets.filter((t) => loaded.adapter.kinds.includes(t.kind));
    if (!targets.length) { rec.reason = `no ${loaded.adapter.kinds.join(" or ")} targets configured`; continue; }
    const t0 = Date.now();
    const ctx: ScanContext = { targets, options: entry, now, exec: deps.exec ?? defaultExec, which: deps.which ?? defaultWhich };
    const minutes = typeof entry.deadline_minutes === "number" && entry.deadline_minutes > 0 ? entry.deadline_minutes : DEFAULT_SCANNER_DEADLINE_MIN;
    try {
      const res = await withDeadline(loaded.adapter.run(ctx), minutes, `${name} adapter`);
      rec.duration_ms = Date.now() - t0;
      rec.notes = res.notes ?? [];
      if (res.status === "ran") {
        const { accepted, dropped } = acceptFindings(loaded.adapter, res.findings, targets);
        rec.status = "ran";
        rec.findings = accepted.length;
        rec.dropped = dropped.unlisted + dropped.invalid;
        if (dropped.unlisted) rec.notes.push(`${dropped.unlisted} finding(s) dropped: target not in scanners.json`);
        if (dropped.invalid) rec.notes.push(`${dropped.invalid} finding(s) dropped: bad severity, category or check`);
        const listed = new Set(targets.map((t) => t.value));
        outcomes.push({ scanner: name, findings: accepted, covered: new Set(res.covered.filter((c) => listed.has(c))) });
      } else {
        rec.status = res.status;
        rec.reason = res.reason ?? (res.status === "unavailable" ? "tool not installed" : "adapter skipped");
      }
    } catch (err) {
      rec.duration_ms = Date.now() - t0;
      rec.status = "failed";
      rec.reason = oneLine((err as Error).message, 400);
    }
  }

  // Nothing ran: the ledger stays as it is. Writing an empty one would read as a clean scan.
  if (!outcomes.length) return finish();

  const { ledger: next, stats } = mergeLedger(prev, outcomes, now());
  for (const [name, n] of Object.entries(stats.resolvedBy)) perScanner.get(name)!.resolved = n;
  record.outcome = "ran";
  record.totals = { opened: stats.opened, updated: stats.updated, resolved: stats.resolved, pruned: stats.pruned, open: next.filter((f) => !f.resolved_at).length };
  try {
    const text = ledgerText(next);
    parseScannerLedger(text, ledger);
    writeAtomic(ledger, text, io);
    record.ledger_written = true;
  } catch (err) {
    record.error = `ledger not written, the previous one is intact: ${(err as Error).message}`;
  }
  return finish();
}

// ---------- reporting ----------

const ago = (iso: string, nowMs: number): string => {
  const h = (nowMs - Date.parse(iso)) / 3_600_000;
  return h < 1 ? `${Math.max(0, Math.round(h * 60))} min ago` : h < 48 ? `${Math.round(h)} h ago` : `${Math.round(h / 24)} days ago`;
};

export function formatRecord(r: RunRecord, nowMs: number = Date.now()): string[] {
  const lines: string[] = [];
  const stale = nowMs - Date.parse(r.finished || r.started) > STALE_AFTER_MS;
  lines.push(`last run ${r.finished || r.started} (${ago(r.finished || r.started, nowMs)})${stale ? "  WARNING: older than 36 hours, the nightly scan may not be running" : ""}`);
  if (r.outcome === "no-targets") lines.push(`No targets in ${r.config}; nothing to scan. List the URLs and repos you own there.`);
  else if (r.outcome === "nothing-ran") lines.push(`No scanner ran, so the ledger was not touched.`);
  else lines.push(`ledger ${r.ledger}${r.ledger_written ? "" : " (NOT written)"}${r.totals ? `: ${r.totals.open} open, ${r.totals.opened} new, ${r.totals.resolved} resolved` : ""}`);
  const w = Math.max(10, ...r.scanners.map((s) => s.name.length));
  for (const s of r.scanners) {
    const detail = s.status === "ran" ? `${s.findings} finding(s)${s.resolved ? `, ${s.resolved} resolved` : ""}` : s.reason ?? "";
    lines.push(`  ${s.name.padEnd(w)}  ${s.status.padEnd(11)} ${detail}`);
    for (const n of s.notes) lines.push(`  ${" ".repeat(w)}  note: ${n}`);
  }
  for (const e of r.adapter_errors) lines.push(`  adapter file skipped: ${e.file}: ${e.error}`);
  if (r.error) lines.push(`ERROR: ${r.error}`);
  return lines;
}

export function statusLines(): { lines: string[]; ok: boolean } {
  let record: RunRecord | null = null;
  try { record = JSON.parse(readFileSync(lastRunPath(), "utf8")) as RunRecord; } catch { /* none yet */ }
  if (record) return { lines: formatRecord(record), ok: !record.error && !record.scanners.some((s) => s.status === "failed") };
  try {
    const cfg = loadConfig();
    return {
      lines: [`No run recorded yet (${lastRunPath()}).`, `${cfg.targets.length} target(s) in ${configPath()}`, ...Object.entries(cfg.scanners).map(([n, e]) => `  ${n.padEnd(10)}  ${e.enabled === false ? "disabled" : "enabled, not run yet"}`)],
      ok: true,
    };
  } catch (err) { return { lines: [(err as Error).message], ok: false }; }
}

// ---------- CLI ----------

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0];
  const json = args.includes("--json");
  if (cmd === "run") {
    const onlyIdx = args.indexOf("--only");
    const only = onlyIdx >= 0 ? (args[onlyIdx + 1] ?? "").split(",").filter(Boolean) : undefined;
    let record: RunRecord;
    try { record = await runScan({ only }); } catch (err) {
      console.error(`[scanrun] ${(err as Error).message}`);
      process.exit(1);
    }
    if (json) console.log(JSON.stringify(record, null, 2));
    else for (const l of formatRecord(record)) console.log(l);
    // A scanner that failed does not fail the run, so the nightly sync still mirrors what the others found; `status` exits 1 for it.
    process.exit(record.error ? 1 : 0);
  }
  if (cmd === "status") {
    const s = statusLines();
    if (json) {
      try { console.log(readFileSync(lastRunPath(), "utf8").trim()); } catch { console.log(JSON.stringify({ outcome: "never-run", config: configPath() })); }
    } else for (const l of s.lines) console.log(l);
    process.exit(s.ok ? 0 : 1);
  }
  console.error("usage: bun ScanRun.ts run [--json] [--only a,b] | status [--json]");
  process.exit(2);
}

if (import.meta.main) { main(); }
