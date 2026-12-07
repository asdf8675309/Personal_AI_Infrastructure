/** nuclei on recorded JSONL (fixtures/nuclei-sample.jsonl) through an injected exec: the binary is never run. */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import nuclei, { categoryFor, EXCLUDED_TAGS, nucleiArgs, parseNucleiJsonl } from "./nuclei";
import type { ExecFn, ScanContext, Target } from "./types";

const SAMPLE = readFileSync(join(import.meta.dir, "fixtures", "nuclei-sample.jsonl"), "utf8");
const targets: Target[] = [
  { kind: "url", value: "https://app.google.com" },
  { kind: "url", value: "https://www.google.com" },
];

describe("command line", () => {
  test("excludes intrusive, dos, fuzz and brute and sets a rate limit", () => {
    const argv = nucleiArgs("/tmp/list.txt");
    const tags = argv[argv.indexOf("-exclude-tags") + 1]!.split(",");
    expect(tags).toEqual(["intrusive", "dos", "fuzz", "brute"]);
    expect([...EXCLUDED_TAGS] as string[]).toEqual(tags);
    expect(Number(argv[argv.indexOf("-rate-limit") + 1])).toBeGreaterThan(0);
    expect(argv).toContain("-no-interactsh");
    expect(argv).toContain("-disable-update-check");
  });

  test("the run sends that command line, with a configured rate limit, to exec", async () => {
    let seen: string[] = [];
    const exec: ExecFn = async (argv) => { seen = argv; return { code: 0, stdout: "", stderr: "", timedOut: false }; };
    const ctx: ScanContext = { targets, options: { rate_limit: 3 }, now: () => new Date(), exec, which: () => "/usr/bin/nuclei" };
    await nuclei.run(ctx);
    expect(seen[0]).toBe("nuclei");
    expect(seen[seen.indexOf("-exclude-tags") + 1]).toBe("intrusive,dos,fuzz,brute");
    expect(seen[seen.indexOf("-rate-limit") + 1]).toBe("3");
  });
});

describe("recorded output", () => {
  const parsed = parseNucleiJsonl(SAMPLE, targets);
  const by = (check: string) => parsed.findings.find((f) => f.check === check);

  test("maps severity, target, category and check", () => {
    expect(by("git-config")).toMatchObject({ target: "https://app.google.com", category: "sensitive-files", severity: "medium" });
    expect(by("expired-ssl")).toMatchObject({ target: "https://app.google.com", category: "tls", severity: "high" });
    expect(by("cors-misconfig:reflected-origin")).toMatchObject({ target: "https://www.google.com", category: "cors", severity: "low" });
    expect(by("generic-api-key")).toMatchObject({ target: "https://www.google.com", category: "client-secrets", severity: "critical" });
  });

  test("drops a host that is not in the config, and a match that escaped to an unlisted host", () => {
    expect(parsed.findings.some((f) => f.target.includes("unlisted"))).toBe(false);
    expect(parsed.findings.some((f) => f.check === "open-redirect")).toBe(false);
    expect(parsed.dropped.unlisted).toBe(2);
  });

  test("info severity and unreadable lines are counted, not recorded", () => {
    expect(parsed.findings.some((f) => f.check === "tech-detect")).toBe(false);
    expect(parsed.dropped).toMatchObject({ info: 1, invalid: 1 });
    expect(parsed.findings).toHaveLength(4);
  });

  test("evidence carries the origin and path but never a query string or extracted value", () => {
    const e = by("generic-api-key")!.evidence;
    expect(e).toContain("https://www.google.com/app.js");
    expect(e).not.toContain("LEAKY");
    expect(JSON.stringify(parsed.findings)).not.toContain("LEAKY");
  });

  test("a host on the same name but another port is not the listed target", () => {
    const rec = JSON.stringify({ "template-id": "x", info: { severity: "high", tags: ["cve"] }, host: "https://app.google.com:8443", "matched-at": "https://app.google.com:8443/" });
    expect(parseNucleiJsonl(rec, targets).findings).toEqual([]);
  });
});

describe("categories", () => {
  test("secret tags win over file tags, unknown tags land under config", () => {
    expect(categoryFor(["exposure", "token"])).toBe("client-secrets");
    expect(categoryFor(["ssl"])).toBe("tls");
    expect(categoryFor(["default-login"])).toBe("auth");
    expect(categoryFor(["cve", "rce"])).toBe("vulnerability");
    expect(categoryFor(["whatever"])).toBe("config");
  });
});

describe("availability", () => {
  test("a missing binary is unavailable with an install hint, and exec is never called", async () => {
    let called = false;
    const exec: ExecFn = async () => { called = true; return { code: 0, stdout: "", stderr: "", timedOut: false }; };
    const res = await nuclei.run({ targets, options: {}, now: () => new Date(), exec, which: () => null });
    expect(res.status).toBe("unavailable");
    expect(res.reason).toContain("Install it");
    expect(res.covered).toEqual([]);
    expect(called).toBe(false);
  });

  test("a nonzero exit is an error, never an empty clean scan", async () => {
    const exec: ExecFn = async () => ({ code: 2, stdout: "", stderr: "templates not found", timedOut: false });
    await expect(nuclei.run({ targets, options: {}, now: () => new Date(), exec, which: () => "/usr/bin/nuclei" })).rejects.toThrow(/exited 2: templates not found/);
  });

  test("a timeout is an error", async () => {
    const exec: ExecFn = async () => ({ code: 143, stdout: "", stderr: "", timedOut: true });
    await expect(nuclei.run({ targets, options: {}, now: () => new Date(), exec, which: () => "/usr/bin/nuclei" })).rejects.toThrow(/timed out/);
  });

  test("recorded output through the adapter covers every listed target", async () => {
    const exec: ExecFn = async () => ({ code: 0, stdout: SAMPLE, stderr: "", timedOut: false });
    const res = await nuclei.run({ targets, options: {}, now: () => new Date(), exec, which: () => "/usr/bin/nuclei" });
    expect(res.status).toBe("ran");
    expect(res.findings).toHaveLength(4);
    expect(res.covered).toEqual(["https://app.google.com", "https://www.google.com"]);
  });
});
