/** supplychain over real PackageScan.scan() results on a throwaway repo, with OSV replaced by injected checks: no network. */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scan, type Pkg } from "../PackageScan";
import supplychain, { mapPackageScanReport, runSupplychain } from "./supplychain";
import type { ScanContext, Target } from "./types";

let repo: string;
let target: Target;
const lock = JSON.stringify({ packages: { "": ["app@1.0.0"], left: ["left-pad@1.3.0"], bad: ["evil-lib@2.0.1"] } });

// evil-lib is the only package OSV "knows"; its advisory is classified as malware.
const check = async (pkgs: Pkg[]) => pkgs.map((p) => (p.name === "evil-lib" ? ["MAL-2026-0001"] : []));
const classify = async (ids: string[]) => ({ malicious: new Set(ids), unclassified: [] as string[] });

beforeAll(() => {
  repo = mkdtempSync(join(tmpdir(), "supplychain-test-"));
  writeFileSync(join(repo, "bun.lock"), lock);
  target = { kind: "repo", value: "~/code/app", path: repo };
});
afterAll(() => rmSync(repo, { recursive: true, force: true }));

const ctx = (targets: Target[]): ScanContext => ({ targets, options: {}, now: () => new Date(), exec: async () => ({ code: 0, stdout: "", stderr: "", timedOut: false }), which: () => null });

describe("supplychain", () => {
  test("maps a PackageScan result to a critical finding on the configured target", async () => {
    const res = await runSupplychain(ctx([target]), (repos) => scan(repos, check, classify));
    expect(res.status).toBe("ran");
    expect(res.findings).toEqual([
      { target: "~/code/app", category: "supply-chain", check: "evil-lib@2.0.1", severity: "critical", evidence: expect.stringContaining("bun.lock (MAL-2026-0001)") },
    ]);
    expect(res.covered).toEqual(["~/code/app"]);
  });

  test("a clean scan finds nothing and covers the repo", async () => {
    const res = await runSupplychain(ctx([target]), (repos) => scan(repos, async (pkgs) => pkgs.map(() => []), classify));
    expect(res.findings).toEqual([]);
    expect(res.covered).toEqual(["~/code/app"]);
  });

  test("partial coverage records findings but covers nothing, so a gap never resolves a finding", async () => {
    const failing = async (): Promise<string[][]> => { throw new Error("OSV down"); };
    const report = await scan([repo], failing, classify);
    expect(report.status).toBe("blocked");
    expect(() => mapPackageScanReport(report, [target])).toThrow(/checked no packages/);
    const partial = await scan([repo, join(repo, "gone")], check, classify);
    expect(partial.status).toBe("partial");
    const res = mapPackageScanReport(partial, [target]);
    expect(res.findings).toHaveLength(1);
    expect(res.covered).toEqual([]);
    expect(res.notes?.[0]).toContain("1 repo(s) missing");
  });

  test("the shipped adapter is a repo-kind adapter named supplychain", () => {
    expect(supplychain.name).toBe("supplychain");
    expect(supplychain.kinds).toEqual(["repo"]);
  });
});
