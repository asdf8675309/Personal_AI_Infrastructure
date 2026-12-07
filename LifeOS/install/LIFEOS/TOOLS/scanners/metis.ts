/**
 * metis — runs Metis (AI-assisted code security review) over the repo targets and maps its report to findings.
 * It uses whichever model provider the user configured for Metis; this adapter sends nothing anywhere itself.
 *
 * The Metis command line differs between releases, so the argv is the user's: `scanners.metis.command` in
 * scanners.json, with `{repo}` and `{out}` replaced by the repo path and a report file. The report is read from
 * `{out}` when the command wrote one, else from its stdout. SARIF and Metis's JSON review list are both read.
 *
 * A model can invent a finding, so each one is checked against the source first: the file must be inside the
 * repo, the line must exist, and a quoted snippet must appear in the file. Anything else is dropped, as the
 * private code sweep does.
 */
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import type { RawFinding, ScanContext, ScanResult, ScannerAdapter, Target } from "./types";

const INSTALL_HINT = "metis not found on PATH. Install Metis (https://github.com/arm/metis) and set up its model provider, then set scanners.metis.command in scanners.json.";
const NEEDS_COMMAND = "Metis is installed but scanners.metis.command is not set. Put the argv that reviews one repo and writes a report there, using {repo} and {out} (see AchillesSystem.md, Local nightly scanner).";
const MAX_SOURCE_BYTES = 2_000_000;

export interface MetisItem { file: string; line: number | null; issue: string; severity: string; cwe?: string; quote?: string }

const asString = (v: unknown): string => (typeof v === "string" ? v : "");
const asLine = (v: unknown): number | null => (typeof v === "number" && Number.isInteger(v) && v > 0 ? v : typeof v === "string" && /^\d+$/.test(v) && Number(v) > 0 ? Number(v) : null);

const SARIF_LEVEL: Record<string, string> = { error: "high", warning: "medium", note: "low", none: "low" };

/** Reads a SARIF log or Metis's JSON review list into flat items. Unrecognized shapes throw, so a format change is never read as a clean scan. */
export function parseMetisReport(text: string): MetisItem[] {
  let doc: unknown;
  try { doc = JSON.parse(text); } catch (err) { throw new Error(`Metis report is not valid JSON (${(err as Error).message})`); }
  const items: MetisItem[] = [];

  if (doc && typeof doc === "object" && Array.isArray((doc as { runs?: unknown }).runs)) {
    for (const run of (doc as { runs: Array<{ results?: unknown[] }> }).runs) {
      for (const r of (run.results ?? []) as Array<Record<string, any>>) {
        const loc = r.locations?.[0]?.physicalLocation;
        const sev = asString(r.properties?.severity).toLowerCase() || SARIF_LEVEL[asString(r.level)] || "medium";
        items.push({
          file: asString(loc?.artifactLocation?.uri).replace(/^file:\/\//, ""),
          line: asLine(loc?.region?.startLine),
          issue: asString(r.message?.text) || asString(r.ruleId),
          severity: sev,
          ...(asString(r.ruleId) ? { cwe: asString(r.ruleId) } : {}),
          ...(asString(loc?.region?.snippet?.text) ? { quote: asString(loc.region.snippet.text) } : {}),
        });
      }
    }
    return items;
  }

  const fileEntries: Array<Record<string, any>> | null = Array.isArray(doc) ? (doc as any[])
    : doc && typeof doc === "object" && Array.isArray((doc as any).files) ? (doc as any).files
    : doc && typeof doc === "object" && Array.isArray((doc as any).results) ? (doc as any).results
    : doc && typeof doc === "object" && Array.isArray((doc as any).reviews) ? [{ reviews: (doc as any).reviews }]
    : null;
  if (!fileEntries) throw new Error("Metis report has no runs[], files[], results[] or reviews[] list");
  for (const entry of fileEntries) {
    const reviews = Array.isArray(entry.reviews) ? entry.reviews : Array.isArray(entry.issues) ? entry.issues : null;
    if (!reviews) throw new Error("Metis report entry has no reviews[] list");
    for (const rv of reviews as Array<Record<string, any>>) {
      items.push({
        file: asString(rv.file) || asString(entry.file) || asString(entry.file_path),
        line: asLine(rv.line_number ?? rv.line),
        issue: asString(rv.issue) || asString(rv.title) || asString(rv.reasoning),
        severity: asString(rv.severity).toLowerCase() || "medium",
        ...(asString(rv.cwe) ? { cwe: asString(rv.cwe) } : {}),
        ...(asString(rv.code_snippet ?? rv.snippet ?? rv.quote) ? { quote: asString(rv.code_snippet ?? rv.snippet ?? rv.quote) } : {}),
      });
    }
  }
  return items;
}

const squash = (s: string): string => s.replace(/\s+/g, " ").trim();

/** The repo-relative path of a reported file when it is a real file inside the repo, else null. */
export function sourceFileIn(repoPath: string, file: string): string | null {
  if (!file) return null;
  try {
    const root = realpathSync(repoPath);
    const abs = realpathSync(isAbsolute(file) ? file : resolve(root, file));
    const rel = relative(root, abs);
    if (!rel || rel.startsWith("..") || isAbsolute(rel) || !statSync(abs).isFile()) return null;
    return rel.split(sep).join("/");
  } catch { return null; }
}

export interface Corroborated { findings: RawFinding[]; dropped: number }

/** Keeps only the items whose file, line and quoted snippet are in the source. */
export function corroborate(items: MetisItem[], target: Target): Corroborated {
  const repoPath = target.path ?? target.value;
  const findings = new Map<string, RawFinding>();
  let dropped = 0;
  for (const it of items) {
    const rel = sourceFileIn(repoPath, it.file);
    if (!rel || !it.line || !it.issue) { dropped++; continue; }
    const abs = join(realpathSync(repoPath), rel);
    if (statSync(abs).size > MAX_SOURCE_BYTES) { dropped++; continue; }
    const text = readFileSync(abs, "utf8");
    if (it.line > text.split("\n").length) { dropped++; continue; }
    if (it.quote && squash(it.quote) && !squash(text).includes(squash(it.quote))) { dropped++; continue; }
    const severity = ["critical", "high", "medium", "low"].includes(it.severity) ? it.severity : "medium";
    const slug = (it.cwe || it.issue).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60) || "finding";
    // The check names the file and the weakness class, not the line, so a line that moves does not reopen the finding.
    const check = `${slug}:${rel}`;
    const key = `${target.value}|${check}`;
    const evidence = `${rel}:${it.line} ${squash(it.issue).slice(0, 200)}`;
    const prior = findings.get(key);
    if (!prior) findings.set(key, { target: target.value, category: "code", check, severity, evidence });
    else {
      const order = ["low", "medium", "high", "critical"];
      if (order.indexOf(severity) > order.indexOf(prior.severity)) prior.severity = severity;
      if (prior.evidence.length < 360) prior.evidence += `; ${rel}:${it.line}`;
    }
  }
  return { findings: [...findings.values()], dropped };
}

const adapter: ScannerAdapter = {
  name: "metis",
  description: "Metis AI-assisted code security review over repo targets; findings are corroborated against the source.",
  kinds: ["repo"],
  async run(ctx: ScanContext): Promise<ScanResult> {
    const command = Array.isArray(ctx.options.command) && ctx.options.command.every((a) => typeof a === "string") && ctx.options.command.length ? (ctx.options.command as string[]) : null;
    const bin = command ? command[0]! : "metis";
    if (!ctx.which(bin)) return { status: "unavailable", reason: INSTALL_HINT, findings: [], covered: [] };
    if (!command) return { status: "skipped", reason: NEEDS_COMMAND, findings: [], covered: [] };
    const minutes = typeof ctx.options.timeout_minutes === "number" ? ctx.options.timeout_minutes : 60;
    const findings: RawFinding[] = [];
    const covered: string[] = [];
    const notes: string[] = [];
    const failures: string[] = [];
    for (const t of ctx.targets) {
      const repoPath = t.path ?? t.value;
      if (!existsSync(repoPath)) { failures.push(`${t.value}: path not found`); continue; }
      const dir = mkdtempSync(join(tmpdir(), "scanrun-metis-"));
      try {
        const out = join(dir, "report.json");
        const argv = command.map((a) => a.replaceAll("{repo}", repoPath).replaceAll("{out}", out));
        const r = await ctx.exec(argv, { timeoutMs: minutes * 60_000, cwd: repoPath });
        if (r.timedOut) { failures.push(`${t.value}: Metis timed out after ${minutes} minutes`); continue; }
        if (r.code !== 0) { failures.push(`${t.value}: Metis exited ${r.code}: ${r.stderr.trim().slice(-200)}`); continue; }
        const report = existsSync(out) ? readFileSync(out, "utf8") : r.stdout;
        const c = corroborate(parseMetisReport(report), t);
        findings.push(...c.findings);
        covered.push(t.value);
        if (c.dropped) notes.push(`${t.value}: ${c.dropped} finding(s) dropped, file, line or quoted code not in the source`);
      } catch (err) {
        failures.push(`${t.value}: ${(err as Error).message}`);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
    if (!covered.length && failures.length) throw new Error(failures.join("; "));
    return { status: "ran", findings, covered, ...(notes.length || failures.length ? { notes: [...notes, ...failures.map((f) => `not scanned: ${f}`)] } : {}) };
  },
};

export default adapter;
