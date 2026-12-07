/**
 * baseline — the built-in scanner. Pure TypeScript, nothing to install: certificate expiry, security headers,
 * the HTTP-to-HTTPS redirect and three well-known exposed paths, on each URL target.
 *
 * Every request goes to a host the user listed. Redirects are never followed off the listed origin, and a
 * response body is read only to confirm an exposed path is real (a single-page app answers 200 to everything),
 * never copied into a finding.
 */
import { connect } from "node:tls";
import { isIP } from "node:net";
import type { RawFinding, ScanContext, ScanResult, ScannerAdapter } from "./types";

const DAY_MS = 86_400_000;
const USER_AGENT = "LifeOS-ScanRun/1 (baseline; owner-run security check)";
const MAX_SAME_ORIGIN_HOPS = 3;

interface Fetched { status: number; headers: Headers; body: string; url: string }

async function get(url: string, timeoutMs: number): Promise<Fetched> {
  const res = await fetch(url, { redirect: "manual", headers: { "user-agent": USER_AGENT }, signal: AbortSignal.timeout(timeoutMs) });
  const body = (await res.text().catch(() => "")).slice(0, 4096);
  return { status: res.status, headers: res.headers, body, url };
}

/** GET a URL and follow redirects only while they stay on the same origin. */
async function getSameOrigin(url: string, timeoutMs: number): Promise<{ first: Fetched; last: Fetched }> {
  const origin = new URL(url).origin;
  const first = await get(url, timeoutMs);
  let last = first;
  for (let hop = 0; hop < MAX_SAME_ORIGIN_HOPS && last.status >= 300 && last.status < 400; hop++) {
    const loc = last.headers.get("location");
    if (!loc) break;
    const next = new URL(loc, last.url);
    if (next.origin !== origin) break;
    last = await get(next.toString(), timeoutMs);
  }
  return { first, last };
}

/** Days until the leaf certificate expires (negative when expired). The chain is not judged, only the date. */
export function certDaysLeft(host: string, port: number, timeoutMs: number, now: Date): Promise<number> {
  return new Promise((resolve, reject) => {
    const socket = connect({ host, port, rejectUnauthorized: false, ...(isIP(host) ? {} : { servername: host }) });
    const timer = setTimeout(() => { socket.destroy(); reject(new Error(`TLS handshake with ${host}:${port} timed out`)); }, timeoutMs);
    socket.once("secureConnect", () => {
      clearTimeout(timer);
      const validTo = Date.parse(socket.getPeerCertificate().valid_to);
      socket.end();
      if (Number.isNaN(validTo)) reject(new Error(`no certificate date from ${host}:${port}`));
      else resolve((validTo - now.getTime()) / DAY_MS);
    });
    socket.once("error", (err) => { clearTimeout(timer); reject(err); });
  });
}

export function certFinding(daysLeft: number): { severity: string; evidence: string } | null {
  if (daysLeft < 0) return { severity: "critical", evidence: `certificate expired ${Math.ceil(-daysLeft)} day(s) ago` };
  if (daysLeft <= 14) return { severity: "high", evidence: `certificate expires in ${Math.max(1, Math.floor(daysLeft))} day(s)` };
  if (daysLeft <= 30) return { severity: "medium", evidence: `certificate expires in ${Math.floor(daysLeft)} days` };
  return null;
}

export function headerFindings(headers: Headers, isHttps: boolean): Array<{ category: string; check: string; severity: string; evidence: string }> {
  const out: Array<{ category: string; check: string; severity: string; evidence: string }> = [];
  const csp = headers.get("content-security-policy") ?? "";
  if (isHttps) {
    const hsts = headers.get("strict-transport-security");
    if (!hsts) out.push({ category: "headers", check: "hsts-missing", severity: "medium", evidence: "no Strict-Transport-Security header" });
    else if (/max-age=0\b/i.test(hsts)) out.push({ category: "headers", check: "hsts-missing", severity: "medium", evidence: "Strict-Transport-Security max-age is 0" });
  }
  if (!csp) out.push({ category: "headers", check: "csp-missing", severity: "low", evidence: "no Content-Security-Policy header" });
  if (!/^nosniff$/i.test((headers.get("x-content-type-options") ?? "").trim())) out.push({ category: "headers", check: "nosniff-missing", severity: "low", evidence: "no X-Content-Type-Options: nosniff header" });
  if (!headers.get("x-frame-options") && !/frame-ancestors/i.test(csp)) out.push({ category: "headers", check: "frame-protection-missing", severity: "low", evidence: "no X-Frame-Options header and no CSP frame-ancestors" });
  return out;
}

interface PathProbe { path: string; category: string; check: string; severity: string; confirm: (r: Fetched) => boolean; evidence: string }

/** A path counts as exposed only when its body looks like the real thing, never on a bare 200. */
const PATH_PROBES: PathProbe[] = [
  { path: "/.git/HEAD", category: "sensitive-files", check: "git-exposed", severity: "high", confirm: (r) => r.status === 200 && /^ref: refs\//.test(r.body.trim()), evidence: "GET /.git/HEAD returned a git HEAD file" },
  { path: "/.env", category: "sensitive-files", check: "env-file-exposed", severity: "critical", confirm: (r) => r.status === 200 && !/html/i.test(r.headers.get("content-type") ?? "") && /^[A-Z][A-Z0-9_]*\s*=/m.test(r.body), evidence: "GET /.env returned KEY=value lines (content not recorded)" },
  { path: "/server-status", category: "config", check: "server-status-exposed", severity: "medium", confirm: (r) => r.status === 200 && /Apache Server Status|Server Version:/i.test(r.body), evidence: "GET /server-status returned the Apache status page" },
];

async function scanUrl(target: string, timeoutMs: number, now: Date, notes: string[]): Promise<{ findings: RawFinding[]; covered: boolean }> {
  const u = new URL(target);
  const isHttps = u.protocol === "https:";
  const findings: RawFinding[] = [];
  const add = (category: string, check: string, severity: string, evidence: string) => findings.push({ target, category, check, severity, evidence });

  // The certificate date is read first and without trust checks, so an expired certificate is reported even though the HTTP request below then fails.
  if (isHttps) {
    try {
      const cf = certFinding(await certDaysLeft(u.hostname, Number(u.port || 443), timeoutMs, now));
      if (cf) add("tls", "cert-expiry", cf.severity, cf.evidence);
    } catch (err) { notes.push(`${target} certificate not read: ${(err as Error).message}`); }
  }

  let page: { first: Fetched; last: Fetched };
  try { page = await getSameOrigin(target, timeoutMs); } catch (err) {
    const code = String((err as { code?: unknown }).code ?? "");
    if (/CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ALTNAME/i.test(code)) add("tls", "cert-untrusted", "high", `the certificate does not validate (${code})`);
    notes.push(`${target} not fetched: ${(err as Error).message}`);
    return { findings, covered: false };
  }

  for (const h of headerFindings(page.last.headers, isHttps)) add(h.category, h.check, h.severity, h.evidence);

  // An https target on the default port also has a plain-HTTP side to check; a target on a custom port does not.
  const httpSide = isHttps ? (u.port === "" || u.port === "443" ? `http://${u.hostname}/` : null) : target;
  if (httpSide) {
    try {
      const r = httpSide === target ? page.first : await get(httpSide, timeoutMs);
      const redirectsToHttps = r.status >= 300 && r.status < 400 && /^https:/i.test(new URL(r.headers.get("location") ?? "", httpSide).protocol);
      if (!redirectsToHttps) add("tls", "http-no-https-redirect", "medium", `${httpSide} answered ${r.status} instead of redirecting to https`);
    } catch { /* a closed plain-HTTP port is fine */ }
  }

  for (const probe of PATH_PROBES) {
    try {
      const r = await get(`${u.origin}${probe.path}`, timeoutMs);
      if (probe.confirm(r)) add(probe.category, probe.check, probe.severity, probe.evidence);
    } catch { /* unreachable path: nothing to report */ }
  }
  return { findings, covered: true };
}

const adapter: ScannerAdapter = {
  name: "baseline",
  description: "Built-in checks, nothing to install: TLS expiry, security headers, HTTP-to-HTTPS redirect, exposed /.git/HEAD, /.env and /server-status.",
  kinds: ["url"],
  async run(ctx: ScanContext): Promise<ScanResult> {
    const timeoutMs = typeof ctx.options.timeout_ms === "number" ? ctx.options.timeout_ms : 10_000;
    const findings: RawFinding[] = [];
    const covered: string[] = [];
    const notes: string[] = [];
    for (const t of ctx.targets) {
      const r = await scanUrl(t.value, timeoutMs, ctx.now(), notes);
      findings.push(...r.findings);
      if (r.covered) covered.push(t.value);
    }
    return { status: "ran", findings, covered, ...(notes.length ? { notes } : {}) };
  },
};

export default adapter;
