/**
 * supplychain — wraps PackageScan.ts over the repo targets: each npm release pinned in a bun.lock or
 * package-lock.json is checked against OSV, and a known-malicious one becomes a critical finding. The only
 * thing sent off the machine is package names and versions, to api.osv.dev.
 */
import { basename } from "node:path";
import type { Coverage, Finding, Report } from "../PackageScan";
import type { RawFinding, ScanContext, ScanResult, ScannerAdapter, Target } from "./types";

type ScanFn = (repoPaths: string[]) => Promise<Report>;

/** Maps a PackageScan report to findings. Partial coverage records what it found but covers nothing, so a gap never resolves a finding. */
export function mapPackageScanReport(report: Report, targets: Target[]): ScanResult {
  const byPath = new Map(targets.map((t) => [t.path ?? t.value, t]));
  const merged = new Map<string, RawFinding>();
  for (const f of report.findings as Finding[]) {
    const t = byPath.get(f.repo);
    if (!t) continue;
    const check = `${f.name}@${f.version}`;
    const key = `${t.value}|${check}`;
    const where = `${f.lockfile} (${f.advisories.join(", ")})`;
    const prior = merged.get(key);
    if (prior) prior.evidence += `; ${where}`;
    else merged.set(key, { target: t.value, category: "supply-chain", check, severity: "critical", evidence: `malicious npm release pinned in ${basename(t.path ?? t.value)}: ${where}` });
  }
  const findings = [...merged.values()];
  if (report.status === "blocked") throw new Error("PackageScan checked no packages (no readable lockfile, or OSV unreachable)");
  if (report.status === "partial") {
    return { status: "ran", findings, covered: [], notes: [`partial coverage: ${describeGap(report.coverage)}; nothing resolved this run`] };
  }
  return { status: "ran", findings, covered: targets.map((t) => t.value) };
}

function describeGap(c: Coverage): string {
  return [
    c.repos_missing.length && `${c.repos_missing.length} repo(s) missing`,
    Object.keys(c.lockfiles_skipped).length && "unreadable lockfile formats",
    c.lockfiles_failed.length && `${c.lockfiles_failed.length} lockfile(s) failed to parse`,
    c.dirs_unreadable && `${c.dirs_unreadable} unreadable dir(s)`,
    c.batches_failed && `${c.batches_failed} OSV batch(es) failed`,
    c.advisories_unclassified && `${c.advisories_unclassified} advisory(ies) not classified`,
  ].filter(Boolean).join(", ") || "some input unread";
}

export async function runSupplychain(ctx: ScanContext, scan: ScanFn): Promise<ScanResult> {
  return mapPackageScanReport(await scan(ctx.targets.map((t) => t.path ?? t.value)), ctx.targets);
}

const adapter: ScannerAdapter = {
  name: "supplychain",
  description: "Known-malicious npm releases in repo lockfiles, via PackageScan.ts and OSV.",
  kinds: ["repo"],
  async run(ctx: ScanContext): Promise<ScanResult> {
    const { scan } = await import("../PackageScan");
    return runSupplychain(ctx, (repos) => scan(repos));
  },
};

export default adapter;
