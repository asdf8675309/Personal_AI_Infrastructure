/** metis on recorded reports (fixtures/metis-report.json, metis-sarif.json) against a throwaway repo: the binary is never run. */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import metis, { corroborate, parseMetisReport, sourceFileIn } from "./metis";
import type { ExecFn, ScanContext, Target } from "./types";

const fixture = (name: string) => readFileSync(join(import.meta.dir, "fixtures", name), "utf8");
let root: string, repo: string, target: Target;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), "metis-test-"));
  repo = join(root, "repo");
  mkdirSync(join(repo, "src"), { recursive: true });
  writeFileSync(join(repo, "src", "db.ts"), [
    'import { db } from "./conn";',
    "export function find(req: any) {",
    "  // look the user up",
    '  const rows = db.query("SELECT * FROM users WHERE id = " + req.query.id);',
    "  return rows;",
    "}",
    "",
  ].join("\n"));
  writeFileSync(join(repo, "src", "auth.ts"), ["export function login() {", '  const password = "hunter2";', "  return password;", "}", ""].join("\n"));
  writeFileSync(join(repo, "src", "page.ts"), ["export function show(el: HTMLElement) {", "  el.innerHTML = location.hash;", "}", ""].join("\n"));
  writeFileSync(join(root, "outside.ts"), "export const secret = 1;\n");
  symlinkSync(join(root, "outside.ts"), join(repo, "src", "link.ts"));
  target = { kind: "repo", value: "~/code/app", path: repo };
});
afterAll(() => rmSync(root, { recursive: true, force: true }));

describe("recorded report", () => {
  const out = () => corroborate(parseMetisReport(fixture("metis-report.json")), target);

  test("maps findings tied to file and line, with severity and target", () => {
    const { findings } = out();
    const sql = findings.find((f) => f.check === "cwe-89:src/db.ts");
    expect(sql).toMatchObject({ target: "~/code/app", category: "code", severity: "high" });
    expect(sql!.evidence).toContain("src/db.ts:4");
    const cred = findings.find((f) => f.check === "cwe-798:src/auth.ts");
    expect(cred).toMatchObject({ severity: "critical" });
    expect(cred!.evidence).toContain("src/auth.ts:2");
  });

  test("drops the planted finding whose quoted line is not in the file", () => {
    const { findings } = out();
    expect(findings.some((f) => f.check.startsWith("cwe-95"))).toBe(false);
  });

  test("drops findings for a missing file, a line past the end, and a file outside the repo", () => {
    const { findings, dropped } = out();
    expect(findings.map((f) => f.check).sort()).toEqual(["cwe-798:src/auth.ts", "cwe-89:src/db.ts"]);
    expect(dropped).toBe(4);
  });

  test("a symlink out of the repo is not a file inside it", () => {
    expect(sourceFileIn(repo, "src/link.ts")).toBeNull();
    expect(sourceFileIn(repo, join(repo, "src", "db.ts"))).toBe("src/db.ts");
    expect(sourceFileIn(repo, "../outside.ts")).toBeNull();
  });

  test("reads SARIF too", () => {
    const { findings } = corroborate(parseMetisReport(fixture("metis-sarif.json")), target);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ check: "cwe-79:src/page.ts", severity: "medium", category: "code" });
  });

  test("two findings of one class in one file become one finding naming both lines", () => {
    const report = JSON.stringify({ reviews: [
      { file: "src/auth.ts", line_number: 2, issue: "Hard-coded credential", severity: "High", cwe: "CWE-798" },
      { file: "src/auth.ts", line_number: 3, issue: "Hard-coded credential again", severity: "Critical", cwe: "CWE-798" },
    ] });
    const { findings } = corroborate(parseMetisReport(report), target);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.severity).toBe("critical");
    expect(findings[0]!.evidence).toContain("src/auth.ts:2");
    expect(findings[0]!.evidence).toContain("src/auth.ts:3");
  });

  test("an unrecognized report shape throws instead of reading as a clean scan", () => {
    expect(() => parseMetisReport('{"hello":"world"}')).toThrow(/no runs\[\], files\[\], results\[\] or reviews\[\]/);
    expect(() => parseMetisReport("not json")).toThrow(/not valid JSON/);
    expect(parseMetisReport('{"reviews":[]}')).toEqual([]);
  });
});

describe("the adapter", () => {
  const ctx = (over: Partial<ScanContext>): ScanContext => ({ targets: [target], options: {}, now: () => new Date(), exec: async () => ({ code: 0, stdout: "", stderr: "", timedOut: false }), which: () => "/usr/bin/metis", ...over });

  test("no binary is unavailable, and exec is never called", async () => {
    let called = false;
    const exec: ExecFn = async () => { called = true; return { code: 0, stdout: "", stderr: "", timedOut: false }; };
    const res = await metis.run(ctx({ which: () => null, exec, options: { command: ["metis", "{repo}"] } }));
    expect(res.status).toBe("unavailable");
    expect(res.reason).toContain("Install Metis");
    expect(res.covered).toEqual([]);
    expect(called).toBe(false);
  });

  test("a binary with no command configured is skipped with a pointer to the setting", async () => {
    const res = await metis.run(ctx({}));
    expect(res.status).toBe("skipped");
    expect(res.reason).toContain("scanners.metis.command");
  });

  test("fills {repo} and {out}, reads the report from stdout and covers the repo", async () => {
    let argv: string[] = [];
    const exec: ExecFn = async (a) => { argv = a; return { code: 0, stdout: fixture("metis-report.json"), stderr: "", timedOut: false }; };
    const res = await metis.run(ctx({ exec, options: { command: ["metis", "--path", "{repo}", "--output-file", "{out}"] } }));
    expect(argv[2]).toBe(repo);
    expect(argv[4]).toMatch(/report\.json$/);
    expect(res.status).toBe("ran");
    expect(res.findings).toHaveLength(2);
    expect(res.covered).toEqual(["~/code/app"]);
    expect(res.notes?.[0]).toContain("4 finding(s) dropped");
  });

  test("a nonzero exit is an error, never a clean scan", async () => {
    const exec: ExecFn = async () => ({ code: 1, stdout: "", stderr: "no model provider configured", timedOut: false });
    await expect(metis.run(ctx({ exec, options: { command: ["metis", "{repo}"] } }))).rejects.toThrow(/exited 1: no model provider configured/);
  });
});
