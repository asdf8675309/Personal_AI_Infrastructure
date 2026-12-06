/**
 * The workflows-scanner adapter against the local scanner ledger: absent, present, malformed, and a
 * configured Worker winning over the file. Each case runs in a child process with a scratch HOME, because
 * the adapter finds the Workflows config through os.homedir(), which a running process cannot redirect.
 */
import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const ADAPTER = join(import.meta.dir, "workflows-scanner.ts");

// Runs answers() for SOC-0001 and SOC-0002. With `workerFindings` set, fetch is stubbed to serve them and
// every URL fetched is reported back.
const SCRIPT = `
const { workflowsScanner } = await import(process.env.ADAPTER);
const fetched = [];
if (process.env.WORKER_FINDINGS) globalThis.fetch = async (url) => { fetched.push(String(url)); return new Response(process.env.WORKER_FINDINGS); };
const qs = [
  { id: "SOC-0001", answerer: { adapter: "workflows-scanner", ref: "open-crit-high" } },
  { id: "SOC-0002", answerer: { adapter: "workflows-scanner", ref: "client-secrets" } },
];
try { console.log(JSON.stringify({ answers: await workflowsScanner.answers(qs), fetched })); }
catch (err) { console.log(JSON.stringify({ error: err instanceof Error ? err.message : String(err), fetched })); }
`;

const finding = (over: Record<string, unknown> = {}) => {
  const f = { target: "app.google.com", category: "tls", check: "cert-expiry", severity: "high", evidence: "expires in 5 days", first_seen: "2026-12-01T00:00:00Z", last_seen: "2026-12-01T03:00:00Z", seen_count: 4, resolved_at: null, ...over };
  return { key: `${f.target}|${f.category}|${f.check}`, ...f };
};
const jsonl = (...fs: object[]) => fs.map((f) => JSON.stringify(f)).join("\n") + "\n";

interface Answer { question_id: string; verdict: string; value?: number; evidence: string; computed_from: { touched: string[] } }
interface Out { answers?: Answer[]; error?: string; fetched: string[] }

let dir: string, home: string, ledger: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "socrates-ledger-"));
  home = join(dir, "home");
  mkdirSync(home, { recursive: true });
  ledger = join(dir, "scanner-findings.jsonl");
});
afterEach(() => { rmSync(dir, { recursive: true, force: true }); });

function answer(workerFindings?: object[]): Out {
  const p = Bun.spawnSync([process.execPath, "-e", SCRIPT], {
    stdout: "pipe", stderr: "pipe",
    env: {
      PATH: process.env.PATH ?? "", HOME: home, CLAUDE_CONFIG_DIR: join(home, ".claude"), ADAPTER,
      ACHILLES_SCANNER_LEDGER_PATH: ledger,
      ...(workerFindings ? { WORKER_FINDINGS: JSON.stringify({ findings: workerFindings }) } : {}),
    },
  });
  expect(p.exitCode).toBe(0);
  return JSON.parse(p.stdout.toString()) as Out;
}

describe("workflows-scanner adapter, local ledger", () => {
  test("no Worker and no ledger: unknown, naming the ledger path", () => {
    const out = answer();
    const why = `no scanner Worker configured (~/.config/workflows/config.yaml) and no local ledger (${ledger})`;
    expect(out.answers?.map((a) => [a.question_id, a.verdict, a.evidence])).toEqual([
      ["SOC-0001", "unknown", why],
      ["SOC-0002", "unknown", why],
    ]);
  });

  test("ledger with a persisted high and an exposed secret: both questions fail", () => {
    writeFileSync(ledger, jsonl(
      finding(),
      finding({ category: "client-secrets", check: "api-key-in-bundle", severity: "critical" }),
      finding({ check: "hsts", seen_count: 1 }),
    ));
    const [soc1, soc2] = answer().answers!;
    expect(soc1).toMatchObject({ question_id: "SOC-0001", verdict: "fail", value: 2 });
    expect(soc1!.evidence).toContain("1 critical/high seen fewer than 3 scans, not counted yet");
    expect(soc1!.computed_from.touched[0]).toBe(`local scanner ledger (${ledger})`);
    expect(soc2).toMatchObject({ question_id: "SOC-0002", verdict: "fail", value: 1, evidence: "app.google.com|api-key-in-bundle" });
  });

  test("ledger with only resolved or low findings: both questions pass", () => {
    writeFileSync(ledger, jsonl(
      finding({ resolved_at: "2026-12-02T00:00:00Z" }),
      finding({ category: "sensitive-files", check: "env-file", resolved_at: "2026-12-02T00:00:00Z", resolved_reason: "pass" }),
      finding({ check: "hsts", severity: "low" }),
    ));
    const [soc1, soc2] = answer().answers!;
    expect(soc1).toMatchObject({ verdict: "pass", value: 0, evidence: "0 persisted critical/high across 3 tracked findings" });
    expect(soc2).toMatchObject({ verdict: "pass", value: 0 });
  });

  test("malformed ledger: answers() rejects naming the file and line", () => {
    writeFileSync(ledger, `${JSON.stringify(finding())}\n${JSON.stringify(finding({ seen_count: -1, check: "x" }))}\n`);
    const out = answer();
    expect(out.answers).toBeUndefined();
    expect(out.error).toBe(`scanner ledger ${ledger} line 2: seen_count must be a whole number, 0 or more`);
  });

  test("a ledger with a loose date: answers() rejects naming the file and line", () => {
    writeFileSync(ledger, jsonl(finding({ first_seen: "Dec 1 2026" })));
    expect(answer().error).toBe(`scanner ledger ${ledger} line 1: first_seen must be an ISO 8601 date-time with a zone, such as 2026-12-01T00:00:00Z`);
  });

  test("a configured Worker wins over the ledger", () => {
    mkdirSync(join(home, ".config", "workflows"), { recursive: true });
    writeFileSync(join(home, ".config", "workflows", "config.yaml"), "subdomain: acct\nauth_token: t\n");
    writeFileSync(ledger, jsonl(finding(), finding({ category: "client-secrets", check: "api-key-in-bundle" })));
    const out = answer([]);
    expect(out.fetched).toEqual(["https://infra-security.acct.workers.dev/findings"]);
    expect(out.answers?.map((a) => a.verdict)).toEqual(["pass", "pass"]);
  });
});
