/**
 * nuclei — runs the nuclei binary over the URL targets with safe template tags only and a rate limit, and maps
 * its JSONL output to findings. Install nuclei and fetch its templates once (`nuclei -update-templates`); the
 * scan itself never updates anything (`-duc`) and never calls out to an interaction server (`-ni`).
 */
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { RawFinding, ScanContext, ScanResult, ScannerAdapter, Target } from "./types";

/** Template tags that probe harder than a read-only check. They are always excluded and the user cannot lift them. */
export const EXCLUDED_TAGS = ["intrusive", "dos", "fuzz", "brute"] as const;
export const DEFAULT_RATE_LIMIT = 10;
const INSTALL_HINT = "nuclei not found on PATH. Install it (brew install nuclei, or https://github.com/projectdiscovery/nuclei), then run `nuclei -update-templates` once.";

export function nucleiArgs(listFile: string, opts: { rateLimit?: number; concurrency?: number } = {}): string[] {
  return [
    "nuclei",
    "-l", listFile,
    "-jsonl", "-silent", "-no-color",
    "-severity", "low,medium,high,critical",
    "-exclude-tags", EXCLUDED_TAGS.join(","),
    "-rate-limit", String(opts.rateLimit ?? DEFAULT_RATE_LIMIT),
    "-concurrency", String(opts.concurrency ?? 10),
    "-no-interactsh",
    "-disable-update-check",
  ];
}

/** Tags are checked in this order, so a template tagged both `exposure` and `token` lands under client-secrets. */
const CATEGORY_BY_TAG: Array<[string[], string]> = [
  [["token", "secret", "secrets", "apikey", "keys", "key", "credentials"], "client-secrets"],
  [["exposure", "exposures", "config", "backup", "disclosure", "git", "logs", "files"], "sensitive-files"],
  [["ssl", "tls"], "tls"],
  [["cors"], "cors"],
  [["header", "headers"], "headers"],
  [["default-login", "default-logins", "login", "auth", "panel", "unauth"], "auth"],
  [["dns"], "dns"],
  [["cve", "vulnerability"], "vulnerability"],
];

export function categoryFor(tags: string[]): string {
  const lower = tags.map((t) => t.toLowerCase());
  for (const [names, category] of CATEGORY_BY_TAG) if (names.some((n) => lower.includes(n))) return category;
  return "config";
}

/** A host or URL from nuclei, as hostname plus the port it names (empty when none is named). */
function hostParts(value: string): { hostname: string; port: string } | null {
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `https://${value}`);
    return { hostname: u.hostname.toLowerCase(), port: /^[a-z][a-z0-9+.-]*:\/\//i.test(value) || /:\d+$/.test(value) ? u.port : "" };
  } catch { return null; }
}

function effectivePort(t: URL): string { return t.port || (t.protocol === "https:" ? "443" : "80"); }

/** The configured target a nuclei host belongs to, or null when the host is not one the user listed. */
export function listedTarget(hostLike: string, targets: Target[]): Target | null {
  const h = hostParts(hostLike);
  if (!h) return null;
  for (const t of targets) {
    const u = new URL(t.value);
    if (u.hostname.toLowerCase() === h.hostname && (h.port === "" || h.port === effectivePort(u) || h.port === u.port)) return t;
  }
  return null;
}

const SEVERITIES = new Set(["low", "medium", "high", "critical"]);

interface NucleiRecord {
  "template-id"?: string; "matcher-name"?: string; host?: string; "matched-at"?: string; url?: string;
  info?: { name?: string; severity?: string; tags?: string[] | string };
}

/** Maps nuclei JSONL to findings. Records for hosts the user did not list, and info or unknown severity, are counted and dropped. */
export function parseNucleiJsonl(text: string, targets: Target[]): { findings: RawFinding[]; dropped: { unlisted: number; info: number; invalid: number } } {
  const findings: RawFinding[] = [];
  const dropped = { unlisted: 0, info: 0, invalid: 0 };
  for (const line of text.split("\n")) {
    const raw = line.trim();
    if (!raw) continue;
    let rec: NucleiRecord;
    try { rec = JSON.parse(raw) as NucleiRecord; } catch { dropped.invalid++; continue; }
    const id = rec["template-id"];
    const severity = rec.info?.severity?.toLowerCase();
    if (!id || !rec.host || !severity) { dropped.invalid++; continue; }
    const target = listedTarget(rec.host, targets);
    const matchedAt = rec["matched-at"] ?? rec.url ?? rec.host;
    if (!target || !listedTarget(matchedAt, targets)) { dropped.unlisted++; continue; }
    if (!SEVERITIES.has(severity)) { dropped.info++; continue; }
    const tags = Array.isArray(rec.info?.tags) ? rec.info!.tags : typeof rec.info?.tags === "string" ? rec.info.tags.split(",") : [];
    // The query and fragment can carry tokens, so only the origin and path are recorded.
    let where = matchedAt;
    try { const m = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(matchedAt) ? matchedAt : `https://${matchedAt}`); where = `${m.origin}${m.pathname}`; } catch { /* keep as given */ }
    findings.push({
      target: target.value,
      category: categoryFor(tags),
      check: rec["matcher-name"] ? `${id}:${rec["matcher-name"]}` : id,
      severity,
      evidence: `${rec.info?.name ?? id} (template ${id}) matched at ${where}`,
    });
  }
  return { findings, dropped };
}

const adapter: ScannerAdapter = {
  name: "nuclei",
  description: "nuclei template scan over URL targets, safe tags only (no intrusive, dos, fuzz or brute), rate limited.",
  kinds: ["url"],
  async run(ctx: ScanContext): Promise<ScanResult> {
    if (!ctx.which("nuclei")) return { status: "unavailable", reason: INSTALL_HINT, findings: [], covered: [] };
    const dir = mkdtempSync(join(tmpdir(), "scanrun-nuclei-"));
    try {
      const list = join(dir, "targets.txt");
      writeFileSync(list, ctx.targets.map((t) => t.value).join("\n") + "\n");
      const rate = typeof ctx.options.rate_limit === "number" && ctx.options.rate_limit > 0 ? Math.floor(ctx.options.rate_limit) : DEFAULT_RATE_LIMIT;
      const minutes = typeof ctx.options.timeout_minutes === "number" ? ctx.options.timeout_minutes : 30;
      const r = await ctx.exec(nucleiArgs(list, { rateLimit: rate }), { timeoutMs: minutes * 60_000 });
      if (r.timedOut) throw new Error(`nuclei timed out after ${minutes} minutes`);
      if (r.code !== 0) throw new Error(`nuclei exited ${r.code}: ${r.stderr.trim().slice(-300)}`);
      const { findings, dropped } = parseNucleiJsonl(r.stdout, ctx.targets);
      const notes = [
        dropped.unlisted && `${dropped.unlisted} record(s) dropped: host not in scanners.json`,
        dropped.info && `${dropped.info} info-level record(s) not counted`,
        dropped.invalid && `${dropped.invalid} unreadable record(s) skipped`,
      ].filter((n): n is string => !!n);
      return { status: "ran", findings, covered: ctx.targets.map((t) => t.value), ...(notes.length ? { notes } : {}) };
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
};

export default adapter;
