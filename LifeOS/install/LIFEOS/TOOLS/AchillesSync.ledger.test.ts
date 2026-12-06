/**
 * The local scanner ledger: parse, Worker-over-file precedence, and `Achilles.ts sync-scanner --dry-run`
 * with the ledger absent, present and malformed. Every CLI run gets a scratch HOME and config root.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseScannerLedger, scannerConfig, scannerSource, type ScannerFinding } from "./AchillesSync";

const ACHILLES = join(import.meta.dir, "Achilles.ts");

const finding = (over: Partial<ScannerFinding> = {}): ScannerFinding => {
  const f = { target: "app.google.com", category: "tls", check: "cert-expiry", severity: "high", evidence: "expires in 5 days", first_seen: "2026-12-01T00:00:00Z", last_seen: "2026-12-01T03:00:00Z", seen_count: 4, resolved_at: null, ...over } as ScannerFinding;
  return { ...f, key: over.key ?? `${f.target}|${f.category}|${f.check}` };
};
const jsonl = (...fs: object[]) => fs.map((f) => JSON.stringify(f)).join("\n") + "\n";

let dir: string;
beforeEach(() => { dir = mkdtempSync(join(tmpdir(), "achilles-ledger-")); });
afterEach(() => { rmSync(dir, { recursive: true, force: true }); });

describe("parseScannerLedger", () => {
  test("reads one finding per line and skips blank lines", () => {
    const text = `\n${JSON.stringify(finding())}\n\n${JSON.stringify(finding({ check: "hsts", severity: "medium" }))}\n`;
    const out = parseScannerLedger(text, "ledger.jsonl");
    expect(out.map((f) => f.key)).toEqual(["app.google.com|tls|cert-expiry", "app.google.com|tls|hsts"]);
  });

  test("invalid JSON names the file and line", () => {
    expect(() => parseScannerLedger(`${JSON.stringify(finding())}\n{not json\n`, "ledger.jsonl")).toThrow(/^scanner ledger ledger\.jsonl line 2: not valid JSON/);
  });

  test.each([
    ["a non-object", [1, 2], /line 1: not a JSON object/],
    ["a missing target", { ...finding(), target: undefined }, /line 1: target must be a non-empty string/],
    ["a key that is not target|category|check", finding({ key: "something-else" }), /line 1: key must be "<target>\|<category>\|<check>"/],
    ["a bad first_seen", finding({ first_seen: "yesterday" }), /line 1: first_seen must be an ISO 8601 date-time with a zone/],
    ["a year-only first_seen", finding({ first_seen: "2026" }), /line 1: first_seen must be an ISO 8601 date-time with a zone/],
    ["a loose last_seen", finding({ last_seen: "Dec 1 2026" }), /line 1: last_seen must be an ISO 8601 date-time with a zone/],
    ["a first_seen with no zone", finding({ first_seen: "2026-12-01T00:00:00" }), /line 1: first_seen must be an ISO 8601 date-time with a zone/],
    ["a date-only resolved_at", finding({ resolved_at: "2026-12-02" }), /line 1: resolved_at must be null or an ISO 8601 date-time with a zone/],
    ["a fractional seen_count", finding({ seen_count: 1.5 }), /line 1: seen_count must be a whole number/],
    ["no resolved_at", (({ resolved_at: _r, ...rest }) => rest)(finding()), /line 1: resolved_at is missing/],
    ["an unknown resolved_reason", finding({ resolved_at: "2026-12-02T00:00:00Z", resolved_reason: "fixed" as never }), /line 1: resolved_reason must be one of/],
  ])("rejects %s", (_name, record, re) => {
    expect(() => parseScannerLedger(jsonl(record as object), "ledger.jsonl")).toThrow(re);
  });

  test("a repeated key and first_seen names both lines", () => {
    expect(() => parseScannerLedger(jsonl(finding(), finding({ check: "hsts" }), finding()), "ledger.jsonl")).toThrow(/line 3: repeats app\.google\.com\|tls\|cert-expiry first seen 2026-12-01T00:00:00Z from line 1/);
  });

  test("accepts ISO date-times with an offset or fractional seconds", () => {
    const out = parseScannerLedger(jsonl(finding({ first_seen: "2026-12-01T00:00:00.123+05:30", last_seen: "2026-12-01T03:00-05:00" })), "ledger.jsonl");
    expect(out).toHaveLength(1);
  });

  test("the same key with a new first_seen is a regression, not a repeat", () => {
    const out = parseScannerLedger(jsonl(finding({ resolved_at: "2026-12-02T00:00:00Z" }), finding({ first_seen: "2026-12-03T00:00:00Z" })), "ledger.jsonl");
    expect(out).toHaveLength(2);
  });
});

describe("scannerSource precedence", () => {
  const worker = { url: "https://infra-security.acct.workers.dev", token: "t" };

  test("no Worker and no file is no scanner", () => {
    expect(scannerSource(null, join(dir, "absent.jsonl"))).toBeNull();
  });

  test("no Worker and a file is the ledger", () => {
    const p = join(dir, "ledger.jsonl");
    writeFileSync(p, jsonl(finding()));
    expect(scannerSource(null, p)).toEqual({ kind: "ledger", path: p });
  });

  test("a configured Worker wins over an existing file", () => {
    const p = join(dir, "ledger.jsonl");
    writeFileSync(p, jsonl(finding()));
    expect(scannerSource(worker, p)).toEqual({ kind: "worker", cfg: worker });
  });

  test("a Worker read from the workflows config wins over an existing file", () => {
    mkdirSync(join(dir, ".config", "workflows"), { recursive: true });
    writeFileSync(join(dir, ".config", "workflows", "config.yaml"), "subdomain: acct\nauth_token: t\n");
    const p = join(dir, "ledger.jsonl");
    writeFileSync(p, jsonl(finding()));
    expect(scannerSource(scannerConfig(dir), p)?.kind).toBe("worker");
  });
});

describe("Achilles.ts sync-scanner --dry-run", () => {
  const run = (ledger: string) => {
    const home = join(dir, "home");
    mkdirSync(home, { recursive: true });
    const p = Bun.spawnSync([process.execPath, ACHILLES, "sync-scanner", "--dry-run", "--json"], {
      stdout: "pipe", stderr: "pipe",
      env: {
        PATH: process.env.PATH ?? "",
        HOME: home,
        CLAUDE_CONFIG_DIR: join(home, ".claude"),
        ACHILLES_REGISTRY_PATH: join(dir, "registry.json"),
        ACHILLES_SCANNER_LEDGER_PATH: ledger,
      },
    });
    return { code: p.exitCode, out: p.stdout.toString(), err: p.stderr.toString() };
  };

  test("absent ledger: nothing to sync, naming both places a scanner can come from", () => {
    const absent = join(dir, "absent.jsonl");
    const r = run(absent);
    expect(r.code).toBe(0);
    expect(r.err).toContain(`no scanner configured (~/.config/workflows/config.yaml or the local ledger ${absent}) — nothing to sync`);
    expect(r.out).not.toContain('"dry_run":true,"scanner"');
  });

  test("present ledger: persisted findings plan as adds, the rest are skipped", () => {
    const p = join(dir, "ledger.jsonl");
    writeFileSync(p, jsonl(
      finding(),
      finding({ check: "hsts", severity: "medium", seen_count: 1 }),
      finding({ category: "availability", check: "up" }),
      finding({ check: "old", resolved_at: "2026-12-02T00:00:00Z" }),
    ));
    const r = run(p);
    expect(r.code).toBe(0);
    expect(r.err).toContain(`reading the local ledger ${p}`);
    const out = JSON.parse(r.out);
    expect(out).toMatchObject({ dry_run: true, scanner: "ledger", findings: 4, plan: { add: 1 }, skipped: 3 });
    expect(out.actions.map((a: { ref: string }) => a.ref)).toEqual(["workflows:app.google.com|tls|cert-expiry#2026-12-01T00:00:00Z"]);
  });

  test("malformed ledger: exit 1 naming the file and line, no stack trace", () => {
    const p = join(dir, "ledger.jsonl");
    writeFileSync(p, `${JSON.stringify(finding())}\n{"key":\n`);
    const r = run(p);
    expect(r.code).toBe(1);
    expect(r.err).toContain(`scanner ledger ${p} line 2: not valid JSON`);
    expect(r.err).not.toMatch(/\n\s+at /);
  });
});
