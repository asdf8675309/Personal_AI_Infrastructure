/**
 * baseline against local Bun servers only: no network. TLS servers use self-signed certificates made with the
 * openssl CLI at test time (valid for 5 days and for 365); the TLS tests skip when openssl is absent.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import baseline, { certFinding, headerFindings } from "./baseline";
import { defaultExec, defaultWhich, type ScanContext } from "./types";

const HAS_OPENSSL = !!Bun.which("openssl");
const GOOD_HEADERS = {
  "strict-transport-security": "max-age=31536000",
  "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
};

let dir: string;
const servers: Array<{ stop: (force?: boolean) => void }> = [];
const prevTls = process.env.NODE_TLS_REJECT_UNAUTHORIZED;

function makeCert(name: string, days: number): { cert: string; key: string } {
  const key = join(dir, `${name}.key`), cert = join(dir, `${name}.crt`);
  const p = Bun.spawnSync(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", String(days), "-subj", "/CN=127.0.0.1"], { stdout: "pipe", stderr: "pipe" });
  if (p.exitCode !== 0) throw new Error(`openssl failed: ${p.stderr.toString()}`);
  return { cert: readFileSync(cert, "utf8"), key: readFileSync(key, "utf8") };
}

const seen: string[] = [];
function serve(fetchFn: (req: Request) => Response, tls?: { cert: string; key: string }): string {
  const s = Bun.serve({ port: 0, hostname: "127.0.0.1", ...(tls ? { tls } : {}), fetch: (req) => { seen.push(new URL(req.url).pathname); return fetchFn(req); } });
  servers.push(s);
  return `${tls ? "https" : "http"}://127.0.0.1:${s.port}`;
}

const secureSite = (headers: Record<string, string>, extra: (path: string) => Response | null = () => null) => (req: Request): Response => {
  const path = new URL(req.url).pathname;
  return extra(path) ?? (path === "/" ? new Response("<html>ok</html>", { headers: { "content-type": "text/html", ...headers } }) : new Response("not found", { status: 404 }));
};

const ctxFor = (...urls: string[]): ScanContext => ({
  targets: urls.map((value) => ({ kind: "url" as const, value })),
  options: { timeout_ms: 5000 },
  now: () => new Date(),
  exec: defaultExec,
  which: defaultWhich,
});

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), "baseline-test-"));
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
});
afterAll(() => {
  for (const s of servers) s.stop(true);
  rmSync(dir, { recursive: true, force: true });
  if (prevTls === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED; else process.env.NODE_TLS_REJECT_UNAUTHORIZED = prevTls;
});

describe("baseline against local servers", () => {
  test.skipIf(!HAS_OPENSSL)("flags an expiring certificate, a missing HSTS header and an exposed /.git/HEAD", async () => {
    const url = serve(secureSite({ "x-content-type-options": "nosniff", "content-security-policy": "default-src 'self'; frame-ancestors 'none'" }, (p) => (p === "/.git/HEAD" ? new Response("ref: refs/heads/main\n") : null)), makeCert("short", 5));
    const res = await baseline.run(ctxFor(url));
    const checks = res.findings.map((f) => `${f.category}/${f.check}/${f.severity}`).sort();
    expect(checks).toContain("tls/cert-expiry/high");
    expect(checks).toContain("headers/hsts-missing/medium");
    expect(checks).toContain("sensitive-files/git-exposed/high");
    expect(res.findings.every((f) => f.target === url)).toBe(true);
    expect(res.covered).toEqual([url]);
  });

  test.skipIf(!HAS_OPENSSL)("flags nothing on a clean server", async () => {
    const url = serve(secureSite(GOOD_HEADERS), makeCert("long", 365));
    const res = await baseline.run(ctxFor(url));
    expect(res.findings).toEqual([]);
    expect(res.status).toBe("ran");
    expect(res.covered).toEqual([url]);
  });

  test("a single-page app that answers 200 to every path is not an exposed .git or .env", async () => {
    const url = serve(() => new Response("<html><body>app shell</body></html>", { headers: { "content-type": "text/html", ...GOOD_HEADERS, "x-frame-options": "DENY" } }));
    const res = await baseline.run(ctxFor(url));
    expect(res.findings.map((f) => f.check)).toEqual(["http-no-https-redirect"]);
  });

  test("an exposed .env is critical and its content is never copied into the evidence", async () => {
    const url = serve((req) => {
      const p = new URL(req.url).pathname;
      if (p === "/.env") return new Response("API_KEY=sk-not-for-the-ledger\nDB_PASS=hunter2\n", { headers: { "content-type": "text/plain" } });
      return new Response("ok", { headers: { ...GOOD_HEADERS, "x-frame-options": "DENY" } });
    });
    const res = await baseline.run(ctxFor(url));
    const env = res.findings.find((f) => f.check === "env-file-exposed");
    expect(env).toMatchObject({ category: "sensitive-files", severity: "critical" });
    expect(JSON.stringify(res.findings)).not.toContain("sk-not-for-the-ledger");
    expect(JSON.stringify(res.findings)).not.toContain("hunter2");
  });

  test("a plain-HTTP target that answers 200 gets the redirect finding, a 301 to https does not", async () => {
    const plain = serve(() => new Response("ok", { headers: { ...GOOD_HEADERS, "x-frame-options": "DENY" } }));
    const redirecting = serve(() => new Response(null, { status: 301, headers: { location: "https://www.google.com/", ...GOOD_HEADERS, "x-frame-options": "DENY" } }));
    const a = await baseline.run(ctxFor(plain));
    const b = await baseline.run(ctxFor(redirecting));
    expect(a.findings.map((f) => f.check)).toContain("http-no-https-redirect");
    expect(b.findings.map((f) => f.check)).not.toContain("http-no-https-redirect");
  });

  test("an unreachable target is not covered and produces no findings", async () => {
    const dead = serve(() => new Response("x"));
    const port = new URL(dead).port;
    servers.pop()!.stop(true);
    const res = await baseline.run(ctxFor(`http://127.0.0.1:${port}`));
    expect(res.findings).toEqual([]);
    expect(res.covered).toEqual([]);
    expect(res.notes?.[0]).toContain("not fetched");
  });

  test("a redirect off the listed origin is never followed", async () => {
    seen.length = 0;
    const other = serve(() => new Response("other host", { headers: { ...GOOD_HEADERS } }));
    const url = serve(() => new Response(null, { status: 302, headers: { location: `${other}/landing` } }));
    await baseline.run(ctxFor(url));
    expect(seen).not.toContain("/landing");
  });
});

describe("pure checks", () => {
  test("certFinding grades by days left", () => {
    expect(certFinding(-3)).toMatchObject({ severity: "critical" });
    expect(certFinding(5)).toMatchObject({ severity: "high" });
    expect(certFinding(20)).toMatchObject({ severity: "medium" });
    expect(certFinding(90)).toBeNull();
  });

  test("headerFindings skips HSTS on plain HTTP and accepts CSP frame-ancestors as clickjacking protection", () => {
    const h = new Headers({ "content-security-policy": "frame-ancestors 'none'", "x-content-type-options": "nosniff" });
    expect(headerFindings(h, false)).toEqual([]);
    expect(headerFindings(h, true).map((f) => f.check)).toEqual(["hsts-missing"]);
  });
});
