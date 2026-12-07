/**
 * ScanRun: config, adapter loading, the safety filter, ledger merge, atomic writes, status and the CLI.
 * Every test gets its own scratch home and ledger; scanners other than the shipped ones are throwaway adapter
 * files whose results come from the FAKE_RESULT environment variable, so one file can play many nights.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseScannerLedger, type ScannerFinding } from "./AchillesSync";
import { acceptFindings, formatRecord, loadAdapters, mergeLedger, parseConfig, runScan, statusLines, type FsIo, type RunRecord } from "./ScanRun";
import type { RawFinding, ScannerAdapter } from "./scanners/types";

const SCANRUN = join(import.meta.dir, "ScanRun.ts");
const ACHILLES = join(import.meta.dir, "Achilles.ts");
const TEMPLATE = join(import.meta.dir, "..", "..", "USER", "SECURITY", "SCANNERS", "scanners.json");

const SITE = "https://app.google.com";
const night = (n: number) => () => new Date(Date.UTC(2026, 11, 1 + n, 3, 0, 0));
const ENV_KEYS = ["SCANRUN_HOME", "SCANRUN_ADAPTER_DIR", "SCANRUN_SHIPPED_ADAPTER_DIR", "ACHILLES_SCANNER_LEDGER_PATH", "FAKE_RESULT", "FAKE_RESULT_FAKE", "FAKE_RESULT_OTHER"];
const saved: Record<string, string | undefined> = {};

let dir: string, home: string, ledger: string, adapters: string, emptyShipped: string;

const fakeAdapter = (name: string, kinds = '["url"]') => `export default { name: "${name}", description: "test adapter", kinds: ${kinds}, async run(ctx) {
  const c = JSON.parse(process.env["FAKE_RESULT_${name.toUpperCase()}"] ?? process.env.FAKE_RESULT ?? "{}");
  if (c.throw) throw new Error(c.throw);
  return { status: c.status ?? "ran", reason: c.reason, findings: c.findings ?? [], covered: c.covered ?? ctx.targets.map((t) => t.value) };
} };\n`;

const writeConfig = (cfg: object) => writeFileSync(join(home, "scanners.json"), JSON.stringify(cfg));
const urlConfig = (scanners: Record<string, object>, urls = [SITE]) => ({ targets: urls.map((value) => ({ kind: "url", value })), scanners });
const result = (r: object, adapter?: string) => { process.env[adapter ? `FAKE_RESULT_${adapter.toUpperCase()}` : "FAKE_RESULT"] = JSON.stringify(r); };
const weakness = (over: Partial<RawFinding> = {}): RawFinding => ({ target: SITE, category: "headers", check: "hsts-missing", severity: "medium", evidence: "no HSTS", ...over });
const readLedger = () => parseScannerLedger(readFileSync(ledger, "utf8"), ledger);

beforeEach(() => {
  for (const k of ENV_KEYS) saved[k] = process.env[k];
  dir = mkdtempSync(join(tmpdir(), "scanrun-test-"));
  home = join(dir, "home");
  adapters = join(home, "adapters");
  emptyShipped = join(dir, "no-shipped");
  ledger = join(dir, "ledger.jsonl");
  mkdirSync(adapters, { recursive: true });
  mkdirSync(emptyShipped);
  process.env.SCANRUN_HOME = home;
  process.env.SCANRUN_SHIPPED_ADAPTER_DIR = emptyShipped;
  process.env.ACHILLES_SCANNER_LEDGER_PATH = ledger;
  delete process.env.SCANRUN_ADAPTER_DIR;
  for (const k of ["FAKE_RESULT", "FAKE_RESULT_FAKE", "FAKE_RESULT_OTHER"]) delete process.env[k];
  writeFileSync(join(adapters, "fake.ts"), fakeAdapter("fake"));
});
afterEach(() => {
  for (const k of ENV_KEYS) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  rmSync(dir, { recursive: true, force: true });
});

describe("config", () => {
  test("ISC-8: the shipped template has no targets, and a run with it does nothing and says so", async () => {
    const template = readFileSync(TEMPLATE, "utf8");
    expect(parseConfig(template, TEMPLATE).targets).toEqual([]);
    writeFileSync(join(home, "scanners.json"), template);
    const rec = await runScan({ now: night(0) });
    expect(rec.outcome).toBe("no-targets");
    expect(rec.ledger_written).toBe(false);
    expect(existsSync(ledger)).toBe(false);
    expect(formatRecord(rec, night(0)().getTime()).join("\n")).toContain("nothing to scan");
  });

  test("the template enables baseline, nuclei and supplychain and leaves metis off", () => {
    const cfg = parseConfig(readFileSync(TEMPLATE, "utf8"), TEMPLATE);
    expect(Object.entries(cfg.scanners).map(([n, e]) => `${n}:${e.enabled}`)).toEqual(["baseline:true", "nuclei:true", "supplychain:true", "metis:false"]);
  });

  test.each([
    ["invalid JSON", "{nope", /not valid JSON/],
    ["no targets list", "{}", /targets must be a list/],
    ["a target with a bad kind", '{"targets":[{"kind":"host","value":"google.com"}]}', /targets\[0\] must be/],
    ["a non-http URL", '{"targets":[{"kind":"url","value":"ftp://google.com"}]}', /http or https URL/],
    ["a URL with credentials", '{"targets":[{"kind":"url","value":"https://user:pw@google.com"}]}', /must not carry credentials/],
    ["a scanner name with capitals", '{"targets":[],"scanners":{"Nuclei":{}}}', /scanner name "Nuclei"/],
  ])("rejects %s, naming the file", (_n, text, re) => {
    expect(() => parseConfig(text, "scanners.json")).toThrow(re);
    expect(() => parseConfig(text, "scanners.json")).toThrow(/scanner config scanners\.json/);
  });

  test("a repo target expands ~ and duplicates collapse", () => {
    const cfg = parseConfig('{"targets":[{"kind":"repo","value":"~/code/app"},{"kind":"repo","value":"~/code/app"}]}', "c.json");
    expect(cfg.targets).toHaveLength(1);
    expect(cfg.targets[0]!.path).not.toContain("~");
  });
});

describe("adapter loading", () => {
  test("ISC-6: one adapter file plus one config entry runs with no runner edit", async () => {
    writeConfig(urlConfig({ fake: { enabled: true } }));
    result({ findings: [weakness()] });
    const rec = await runScan({ now: night(0) });
    expect(rec.scanners).toMatchObject([{ name: "fake", status: "ran", findings: 1 }]);
    expect(readLedger().map((f) => f.key)).toEqual([`${SITE}|headers|fake/hsts-missing`]);
  });

  test("a shipped adapter wins a name clash and the user's file is reported", async () => {
    writeFileSync(join(emptyShipped, "dup.ts"), fakeAdapter("dup"));
    writeFileSync(join(adapters, "dup.ts"), fakeAdapter("dup"));
    const load = await loadAdapters(emptyShipped, adapters);
    expect(load.adapters.get("dup")!.source).toBe("shipped");
    expect(load.errors).toEqual([{ file: join(adapters, "dup.ts"), error: expect.stringContaining('already taken by the shipped adapter') }]);
  });

  test("a file that fails to load is skipped and reported, and the others still run", async () => {
    writeFileSync(join(adapters, "broken.ts"), "export default { this is not valid typescript");
    writeFileSync(join(adapters, "shapeless.ts"), "export default { name: 'shapeless' };\n");
    writeFileSync(join(adapters, "helper.test.ts"), "throw new Error('tests are never loaded');\n");
    writeFileSync(join(adapters, "types.ts"), "throw new Error('types.ts is never loaded');\n");
    writeConfig(urlConfig({ fake: {} }));
    result({ findings: [weakness()] });
    const rec = await runScan({ now: night(0) });
    expect(rec.scanners[0]).toMatchObject({ name: "fake", status: "ran" });
    expect(rec.adapter_errors.map((e) => e.file.split("/").pop()).sort()).toEqual(["broken.ts", "shapeless.ts"]);
    expect(rec.adapter_errors.find((e) => e.file.endsWith("broken.ts"))!.error).toContain("failed to load");
    expect(rec.adapter_errors.find((e) => e.file.endsWith("shapeless.ts"))!.error).toContain("description");
    expect(formatRecord(rec).join("\n")).toContain("adapter file skipped");
  });

  test("SCANRUN_ADAPTER_DIR overrides the user folder", async () => {
    const other = join(dir, "other-adapters");
    mkdirSync(other);
    writeFileSync(join(other, "elsewhere.ts"), fakeAdapter("elsewhere"));
    process.env.SCANRUN_ADAPTER_DIR = other;
    writeConfig(urlConfig({ elsewhere: {} }));
    result({ findings: [] });
    const rec = await runScan({ now: night(0) });
    expect(rec.scanners[0]).toMatchObject({ name: "elsewhere", status: "ran" });
  });
});

describe("documentation", () => {
  const DOC = readFileSync(join(import.meta.dir, "..", "DOCUMENTATION", "Achilles", "AchillesSystem.md"), "utf8");

  test("the example adapter in AchillesSystem.md loads and runs as written", async () => {
    const example = DOC.split("### Add your own scanner")[1]!.match(/```ts\n([\s\S]*?)```/)![1]!;
    writeFileSync(join(adapters, "robots-check.ts"), example);
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("nope", { status: 404 }) });
    try {
      const url = `http://127.0.0.1:${server.port}`;
      writeConfig(urlConfig({ "robots-check": {} }, [url]));
      const rec = await runScan({ now: night(0) });
      expect(rec.adapter_errors).toEqual([]);
      expect(rec.scanners[0]).toMatchObject({ name: "robots-check", status: "ran", findings: 1 });
      expect(readLedger()[0]).toMatchObject({ key: `${url}|config|robots-check/robots-missing`, severity: "low" });
    } finally { server.stop(true); }
  });

  test("the security-scan workflow runs ScanRun.ts nightly and the doc names its setup commands", () => {
    const wf = readFileSync(join(import.meta.dir, "..", "..", "USER", "WORKFLOWS", "security-scan.workflow.yaml"), "utf8");
    expect(wf).toMatch(/type: schedule\n\s+cron: "0 3 \* \* \*"/);
    expect(wf).toContain('TOOLS/ScanRun.ts" run --json');
    expect(wf).toContain('TOOLS/Achilles.ts" sync-scanner');
    for (const cmd of ["ScanRun.ts run", "ScanRun.ts status", "schedule-install.ts install security-scan", "workflow.ts next security-scan", "nuclei -update-templates"]) expect(DOC).toContain(cmd);
  });
});

describe("safety filter", () => {
  test("ISC-1: a finding for a host that is not in scanners.json is dropped and counted", async () => {
    writeConfig(urlConfig({ fake: {} }));
    result({ findings: [weakness(), weakness({ target: "https://unlisted.google.com" })] });
    const rec = await runScan({ now: night(0) });
    expect(readLedger().map((f) => f.target)).toEqual([SITE]);
    expect(rec.scanners[0]!.dropped).toBe(1);
    expect(rec.scanners[0]!.notes.join(" ")).toContain("target not in scanners.json");
  });

  test("a url adapter cannot report on a repo target, nor an unknown severity or a pipe in a check", () => {
    const a: ScannerAdapter = { name: "x", description: "d", kinds: ["url"], run: async () => ({ status: "ran", findings: [], covered: [] }) };
    const targets = [{ kind: "url" as const, value: SITE }, { kind: "repo" as const, value: "/code/app", path: "/code/app" }];
    const { accepted, dropped } = acceptFindings(a, [
      weakness({ target: "/code/app" }),
      weakness({ severity: "info" }),
      weakness({ check: "a|b", severity: "HIGH" }),
    ], targets);
    expect(dropped).toEqual({ unlisted: 1, invalid: 1 });
    expect(accepted).toEqual([{ key: `${SITE}|headers|x/a/b`, target: SITE, category: "headers", check: "x/a/b", severity: "high", evidence: "no HSTS" }]);
  });
});

describe("ledger merge", () => {
  test("ISC-9: a finding seen on two nights keeps first_seen and seen_count goes 1 to 2", async () => {
    writeConfig(urlConfig({ fake: {} }));
    result({ findings: [weakness()] });
    await runScan({ now: night(0) });
    expect(readLedger()[0]).toMatchObject({ seen_count: 1, first_seen: "2026-12-01T03:00:00.000Z", resolved_at: null });
    await runScan({ now: night(1) });
    const [f] = readLedger();
    expect(readLedger()).toHaveLength(1);
    expect(f).toMatchObject({ seen_count: 2, first_seen: "2026-12-01T03:00:00.000Z", last_seen: "2026-12-02T03:00:00.000Z" });
  });

  test("a second run within hours of the first is the same night and does not add a count", async () => {
    writeConfig(urlConfig({ fake: {} }));
    result({ findings: [weakness()] });
    await runScan({ now: night(0) });
    await runScan({ now: () => new Date(night(0)().getTime() + 3_600_000) });
    expect(readLedger()[0]!.seen_count).toBe(1);
  });

  test("ISC-10: a finding gone on a night its scanner ran clean on that target resolves with reason pass", async () => {
    writeConfig(urlConfig({ fake: {} }));
    result({ findings: [weakness()] });
    await runScan({ now: night(0) });
    result({ findings: [] });
    await runScan({ now: night(1) });
    expect(readLedger()[0]).toMatchObject({ resolved_at: "2026-12-02T03:00:00.000Z", resolved_reason: "pass", seen_count: 1 });
  });

  test("a finding on a target the scanner did not cover is not resolved", async () => {
    writeConfig(urlConfig({ fake: {} }, [SITE, "https://www.google.com"]));
    result({ findings: [weakness()] });
    await runScan({ now: night(0) });
    result({ findings: [], covered: ["https://www.google.com"] });
    await runScan({ now: night(1) });
    expect(readLedger()[0]!.resolved_at).toBeNull();
  });

  test("a regression after resolving is a new record with its own first_seen", async () => {
    writeConfig(urlConfig({ fake: {} }));
    result({ findings: [weakness()] });
    await runScan({ now: night(0) });
    result({ findings: [] });
    await runScan({ now: night(1) });
    result({ findings: [weakness()] });
    await runScan({ now: night(2) });
    const l = readLedger();
    expect(l).toHaveLength(2);
    expect(l[1]).toMatchObject({ first_seen: "2026-12-03T03:00:00.000Z", seen_count: 1, resolved_at: null });
  });

  test("ISC-11: a finding whose scanner did not run is unchanged, whatever the reason", async () => {
    writeConfig(urlConfig({ fake: {}, other: {} }));
    writeFileSync(join(adapters, "other.ts"), fakeAdapter("other"));
    result({ findings: [weakness()] }, "fake");
    result({ findings: [] }, "other");
    await runScan({ now: night(0) });
    const fakeRecord = () => readLedger().find((f) => f.check.startsWith("fake/"));
    const before = fakeRecord();
    // fake does not run, other does and finds something new, so the ledger is rewritten around fake's untouched record.
    const nights: Array<[string, object]> = [["unavailable", { status: "unavailable", reason: "r" }], ["skipped", { status: "skipped", reason: "r" }], ["failed", { throw: "boom" }]];
    for (const [i, [status, fake]] of nights.entries()) {
      result(fake, "fake");
      result({ findings: [weakness({ check: `new-${i}` })] }, "other");
      const rec = await runScan({ now: night(i + 1) });
      expect(rec.scanners.find((s) => s.name === "fake")!.status as string).toBe(status);
      expect(rec.ledger_written).toBe(true);
      expect(fakeRecord()).toEqual(before);
    }
    expect(readLedger().filter((f) => f.check.startsWith("other/"))).toHaveLength(3);
  });

  test("resolved findings are kept for 30 days, then pruned", () => {
    const f = (resolved: string): ScannerFinding => ({ key: `${SITE}|headers|fake/x`, target: SITE, category: "headers", check: "fake/x", severity: "low", evidence: "", first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-01T00:00:00Z", seen_count: 1, resolved_at: resolved, resolved_reason: "pass" });
    const now = new Date("2026-12-07T03:00:00Z");
    const { ledger: l, stats } = mergeLedger([f("2026-11-30T00:00:00Z"), { ...f("2026-10-01T00:00:00Z"), key: `${SITE}|headers|fake/y`, check: "fake/y" }], [], now);
    expect(l.map((x) => x.check)).toEqual(["fake/x"]);
    expect(stats.pruned).toBe(1);
  });
});

describe("a missing tool is never a clean scan", () => {
  const priorNuclei = (): ScannerFinding => ({ key: `${SITE}|tls|nuclei/expired-ssl`, target: SITE, category: "tls", check: "nuclei/expired-ssl", severity: "high", evidence: "expired", first_seen: "2026-11-01T00:00:00Z", last_seen: "2026-11-30T00:00:00Z", seen_count: 30, resolved_at: null });

  test("ISC-4: nuclei absent leaves its open finding open and the ledger bytes identical", async () => {
    delete process.env.SCANRUN_SHIPPED_ADAPTER_DIR;
    writeFileSync(ledger, JSON.stringify(priorNuclei()) + "\n");
    const before = readFileSync(ledger, "utf8");
    writeConfig(urlConfig({ nuclei: { enabled: true } }));
    const rec = await runScan({ now: night(0), which: () => null });
    expect(rec.scanners[0]).toMatchObject({ name: "nuclei", status: "unavailable" });
    expect(rec.scanners[0]!.reason).toContain("Install it");
    expect(rec.outcome).toBe("nothing-ran");
    expect(rec.ledger_written).toBe(false);
    expect(readFileSync(ledger, "utf8")).toBe(before);
  });

  test("ISC-4: with no ledger yet, nothing running creates none, so Socrates reads unknown rather than pass", async () => {
    delete process.env.SCANRUN_SHIPPED_ADAPTER_DIR;
    writeConfig(urlConfig({ nuclei: {} }));
    await runScan({ now: night(0), which: () => null });
    expect(existsSync(ledger)).toBe(false);
  });

  test("ISC-4: a scanner that ran clean writes an empty ledger that exists, which is a different fact", async () => {
    writeConfig(urlConfig({ fake: {} }));
    result({ findings: [] });
    const rec = await runScan({ now: night(0) });
    expect(rec.ledger_written).toBe(true);
    expect(readFileSync(ledger, "utf8")).toBe("");
  });
});

describe("atomic writes", () => {
  const seedLedger = async () => {
    writeConfig(urlConfig({ fake: {} }));
    result({ findings: [weakness()] });
    await runScan({ now: night(0) });
    return readFileSync(ledger, "utf8");
  };
  const leftovers = () => readdirSync(dir).filter((f) => f.includes(".tmp-"));

  test("ISC-3: a failure at the rename leaves the previous ledger intact and no temp file behind", async () => {
    const before = await seedLedger();
    const io: FsIo = { writeFileSync, mkdirSync, unlinkSync: (await import("node:fs")).unlinkSync, renameSync: (() => { throw new Error("disk went away"); }) as never };
    result({ findings: [weakness(), weakness({ check: "csp-missing", severity: "low" })] });
    const rec = await runScan({ now: night(1), io });
    expect(rec.ledger_written).toBe(false);
    expect(rec.error).toContain("the previous one is intact");
    expect(readFileSync(ledger, "utf8")).toBe(before);
    expect(leftovers()).toEqual([]);
  });

  test("ISC-3: a failure partway through writing the temp file leaves the previous ledger intact", async () => {
    const before = await seedLedger();
    const io: FsIo = { mkdirSync, renameSync: (await import("node:fs")).renameSync, unlinkSync: (await import("node:fs")).unlinkSync, writeFileSync: ((p: string) => { writeFileSync(p, '{"key":"half a li'); throw new Error("no space left"); }) as never };
    result({ findings: [] });
    const rec = await runScan({ now: night(1), io });
    expect(rec.error).toContain("no space left");
    expect(readFileSync(ledger, "utf8")).toBe(before);
    expect(leftovers()).toEqual([]);
  });

  test("a malformed existing ledger is never overwritten: the run stops naming the file and line", async () => {
    writeFileSync(ledger, '{"key":\n');
    writeConfig(urlConfig({ fake: {} }));
    result({ findings: [weakness()] });
    const rec = await runScan({ now: night(0) });
    expect(rec.error).toContain(`scanner ledger ${ledger} line 1: not valid JSON`);
    expect(rec.scanners).toEqual([]);
    expect(readFileSync(ledger, "utf8")).toBe('{"key":\n');
  });
});

describe("status", () => {
  test("ISC-7: lists every configured scanner as ran, skipped, unavailable or failed, with the reason", async () => {
    delete process.env.SCANRUN_SHIPPED_ADAPTER_DIR;
    writeConfig(urlConfig({ baseline: { enabled: false }, nuclei: { enabled: true }, fake: {}, boom: {}, ghost: {}, metis: {} }));
    result({ findings: [] });
    writeFileSync(join(adapters, "boom.ts"), `export default { name: "boom", description: "d", kinds: ["url"], async run() { throw new Error("it broke"); } };\n`);
    await runScan({ now: night(0), which: () => null });
    const text = statusLines().lines.join("\n");
    expect(text).toMatch(/baseline\s+skipped\s+disabled in scanners\.json/);
    expect(text).toMatch(/nuclei\s+unavailable\s+nuclei not found on PATH/);
    expect(text).toMatch(/fake\s+ran\s+0 finding\(s\)/);
    expect(text).toMatch(/boom\s+failed\s+it broke/);
    expect(text).toMatch(/ghost\s+skipped\s+no adapter named "ghost"/);
    expect(text).toMatch(/metis\s+skipped\s+no repo targets configured/);
  });

  test("status before any run lists the configured scanners as not run yet", () => {
    writeConfig(urlConfig({ fake: {}, off: { enabled: false } }));
    const text = statusLines().lines.join("\n");
    expect(text).toContain("No run recorded yet");
    expect(text).toMatch(/fake\s+enabled, not run yet/);
    expect(text).toMatch(/off\s+disabled/);
  });

  test("a last run older than 36 hours is flagged", () => {
    const rec: RunRecord = { outcome: "ran", started: "2026-12-01T03:00:00Z", finished: "2026-12-01T03:01:00Z", config: "c", ledger: "l", ledger_written: true, targets: { url: 1, repo: 0 }, scanners: [], adapter_errors: [] };
    expect(formatRecord(rec, Date.parse("2026-12-05T00:00:00Z")).join("\n")).toContain("WARNING: older than 36 hours");
    expect(formatRecord(rec, Date.parse("2026-12-01T05:00:00Z")).join("\n")).not.toContain("WARNING");
  });
});

describe("CLI and Achilles", () => {
  const cli = (args: string[], extra: Record<string, string> = {}) => {
    const p = Bun.spawnSync([process.execPath, SCANRUN, ...args], {
      stdout: "pipe", stderr: "pipe",
      env: { PATH: process.env.PATH ?? "", HOME: dir, CLAUDE_CONFIG_DIR: join(dir, ".claude"), SCANRUN_HOME: home, SCANRUN_SHIPPED_ADAPTER_DIR: process.env.SCANRUN_SHIPPED_ADAPTER_DIR ?? "", ACHILLES_SCANNER_LEDGER_PATH: ledger, ...extra },
    });
    return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() };
  };

  test("run with no targets exits 0 and says so; status prints the same record", () => {
    writeConfig({ targets: [], scanners: { fake: {} } });
    const r = cli(["run"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("nothing to scan");
    expect(cli(["status"]).out).toContain("nothing to scan");
    expect(JSON.parse(cli(["run", "--json"]).out).outcome).toBe("no-targets");
  });

  test("a missing config is an error naming the file, exit 1", () => {
    const r = cli(["run"]);
    expect(r.code).toBe(1);
    expect(r.err).toContain(join(home, "scanners.json"));
  });

  test("an unknown command is a usage error", () => {
    expect(cli(["frobnicate"]).code).toBe(2);
  });

  test("ISC-5: baseline against a local server writes ledger lines AchillesSync --dry-run accepts as scanner ledger", async () => {
    delete process.env.SCANRUN_SHIPPED_ADAPTER_DIR;
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => new Response("ok") });
    try {
      const url = `http://127.0.0.1:${server.port}`;
      writeConfig({ targets: [{ kind: "url", value: url }], scanners: { baseline: { enabled: true } } });
      for (let n = 0; n < 3; n++) await runScan({ now: night(n) });
      const lines = readLedger();
      expect(lines.length).toBeGreaterThan(0);
      expect(lines.every((f) => f.target === url && f.check.startsWith("baseline/") && f.seen_count === 3)).toBe(true);
      const p = Bun.spawnSync([process.execPath, ACHILLES, "sync-scanner", "--dry-run", "--json"], {
        stdout: "pipe", stderr: "pipe",
        env: { PATH: process.env.PATH ?? "", HOME: dir, CLAUDE_CONFIG_DIR: join(dir, ".claude"), ACHILLES_REGISTRY_PATH: join(dir, "registry.json"), ACHILLES_SCANNER_LEDGER_PATH: ledger },
      });
      expect(p.exitCode).toBe(0);
      const out = JSON.parse(p.stdout.toString());
      expect(out).toMatchObject({ dry_run: true, scanner: "ledger", findings: lines.length });
      expect(out.plan.add).toBe(lines.length);
    } finally { server.stop(true); }
  });
});
