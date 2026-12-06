#!/usr/bin/env bun
/**
 * @version 1.11.0
 * 1.11.0 (2026-12-06, page checks declared in `analyticsChecks`, empty-template inventory skipped): the live-page
 * analytics checks run only from the `analyticsChecks` list in deploy-registration-gate.json; absent or empty runs
 * none. An install that used the analytics.js probe adds "lifeos-analytics" to keep it (it no longer runs on its own).
 * Example: `"analyticsChecks": ["lifeos-analytics", "plausible", { "name": "stats", "page": "stats.google.com/t.js" },
 * { "name": "workers-logs", "configRoots": ["~/Projects/workers"] }]`. Page entries are any-of: "lifeos-analytics"
 * (an `/analytics.js` script whose SOURCE matches the apex), the script-URL presets "plausible", "google-analytics",
 * "cloudflare-web-analytics" and "fathom", and custom `{ name, page }` substrings; a custom-domain deploy passes when
 * one entry matches, otherwise one gap names the domain and why each failed (the PROJECTS.md no-analytics marker skips
 * page entries). "workers-logs" reads the deploy's wrangler config (wrangler.jsonc, wrangler.json or wrangler.toml)
 * from the deploy command's `cd` targets, the parent of `--config`/`-c`, the tool call's cwd, then
 * `<configRoot>/<worker name>` (worker name from the `Uploaded <name> (` output line); logs are on when
 * `observability.enabled` or `observability.logs.enabled` is true, and logs off is one more gap. Only the top-level
 * `observability` is read; `env.*` overrides are ignored. A config that is found but cannot be parsed is a "could not
 * parse" gap. No wrangler config found, or a deploy that cannot be traced, is skipped silently since an install may mix
 * hosts. `~`, `~/x` and `$HOME/x` expand in cd targets and roots, and a relative root is taken from the home
 * directory. workers-logs runs for workers.dev deploys as well as custom domains and is judged apart from the page
 * entries. Two deploys in one command each keep their own worker name (the nearest preceding `Uploaded` line); their
 * cd targets are used only when each deploy statement carries its own, otherwise just the name is used with the
 * roots. Substring page entries share one page fetch; lifeos-analytics makes its own requests. When only the
 * analytics or logs checks fail, the block text says so instead of "UNREGISTERED PUBLIC DEPLOY". An unknown entry is
 * one gap, never a crash. Each entry resolves to a typed `Check` through
 * `CHECK_PRESETS`. The analytics registry leg is still gated by its own registry config. The inventory leg is not
 * required when infra-inventory.ts is absent or is still the template with an empty TARGETS array; any other
 * inventory, including a truncated, empty or dynamically built one, is still checked.
 * 1.10.0 (2026-10-15, security P1 batch 2 S037): discovery runs as an enforce gate through runGate; a
 * transcript that is missing, not a file, or unparseable is unavailable evidence and holds the stop once
 * (the loop-guard re-stop passes), instead of reading as a turn with no deploys. A record the scan cannot read
 * (a line that is not JSON, a paired deploy result with unreadable content) is counted, never skipped as clean
 * and never allowed to erase deploys already found: those are checked first, then the stop is held once.
 * Fix round 2: a paired deploy result in any content shape outside the supported set (null, missing, a number,
 * an object, a text part whose text is not a string) is counted unreadable, and its text is still read the way
 * the earlier scanner read it, so no host it found is discarded (resultText).
 * 1.9.0 (2026-10-15): the default probe egress goes through SafeFetch, so each
 * request and redirect hop resolves the host once and connects to the checked address (no DNS
 * rebinding between the public-address check and the connect).
 * 1.8.0 (2026-10-14): live probes go out only through publicOnlyFetch,
 * which refuses a host that does not resolve or resolves to any non-public address, on every
 * redirect hop; an error after a deploy was detected holds the stop once instead of passing.
 * 1.7.0 (2026-10-10, hosts found live but outside Bunker): the custom-domain leg also requires
 * Bunker adoption, a bunker.config.ts whose url host or `aliases` names the host (www folded),
 * skipped when Bunker is not installed, the same as the workers.dev leg. Discovery reads
 * LIFEOS/USER/ASSETS, the home of public assets with no repo of their own.
 * 1.6.1 (2026-10-09, review-code row 12): the clean mark is bound to the deploy call that printed
 * the host, so a later redeploy of the same host in the session is probed again (once per turn).
 * 1.6.0 (2026-10-09, rule-enforcer audit): blocks once per TURN, and re-checks at the end of
 * every later turn until the host comes back clean (then it is marked clean for that deploy);
 * an analytics or edge probe that cannot read the site is a gap, not a skip. The turn is the
 * last real user prompt's promptId, so a block's own recovery continuation is not re-blocked.
 * Public deploy registration gate: paired session shell deploy output must have
 * a projects row, optional inventory registration, live analytics wiring and
 * optional edge hardening. A workers.dev-only deploy must have a projects row,
 * a scanner target and Bunker adoption, or a reasoned workersDevExempt prefix in
 * the config; all its gaps fold into one block. cf's boxed (│) output parses
 * the same as plain output (1.5.0, 2026-10-06). USER/CONFIG/deploy-registration-gate.json configures
 * the optional analytics registry leg (absent means not required). Registry
 * literals exclude comments and must sit inside the configured object, if any.
 * A domain-field no-analytics marker skips the registry check and the page entries of analyticsChecks. Probes have
 * deadlines; edge misses retry once. Internal errors with a detected deploy hold the Stop once;
 * probe errors are gaps. Blocks once per host per turn, only after successful state
 * persistence. Compiled observability
 * inventory remains a separate adoption/sync step.
 * TranscriptParser exposes raw JSONL and assistant summaries, not paired calls.
 * Decode raw records and pair shell calls/results by ID; never scan prose.
 * Runnable standalone: bun DeployRegistrationGate.hook.ts < hook-input.json
 */

import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "fs";
import { runGate } from "./lib/gate-run";
import { isAbsolute, join } from "path";
import { homedir } from "os";
import { readHookInput, parseTranscriptFromInput } from "./lib/hook-io";
import { getClaudeDir, lifeosPath } from "./lib/paths";
import { invariant } from "../LIFEOS/TOOLS/Invariant";
import { safeFetch, type SafeFetchOptions } from "../LIFEOS/TOOLS/lib/SafeFetch";

const PROJECTS_MD = lifeosPath("USER", "PROJECTS.md");
const INVENTORY_TS = lifeosPath("USER", "CUSTOMIZATIONS", "WORKFLOWS", "Shared", "infra-inventory.ts");
const STATE_DIR = lifeosPath("MEMORY", "STATE");
const STATE_PATH = join(STATE_DIR, "deploy-registration-gate.json");
const REGISTRY_CONFIG = lifeosPath("USER", "CONFIG", "deploy-registration-gate.json");
// The sweep is a USER-tree tool (never ships). Installs without it skip the edge-
// hardening leg, the same contract as the inventory: absent → not required.
const SWEEP_TOOL = lifeosPath("USER", "SECURITY", "Tools", "SecurityHeadersSweep.ts");
const SWEEP_CMD = `bun '${SWEEP_TOOL.replace(/'/g, "'\\''")}'`;
const PROBE_TIMEOUT_MS = 6000;
const PROBE_RETRY_MS = 5000;

export interface HardeningProbe {
  hsts: boolean;
  csp: boolean;
  spf: boolean;
}

/** Live edge probe: response headers over HTTPS + SPF TXT via DoH. Returns null on any error (fail open). */
export async function probeHardening(
  domain: string,
  fetcher: typeof fetch = PROBE_FETCH,
): Promise<HardeningProbe | null> {
  try {
    // Every redirect hop is checked to stay on this host (or its www twin) over https and the
    // final answer must be 2xx: a followed redirect to another host would read that host's
    // headers as this deploy's hardening (2026-10-13 audit, finding 22). An auth-only API answers its root
    // with 401/403 on purpose, and that answer carries the host's real headers, so it is read too; any other
    // non-2xx still means the probe could not complete (#1719, 2026-10-14).
    const page = await fetchAnalyticsUrl(new URL(`https://${domain}/`), domain, fetcher, "HEAD", true);
    if (!page) return null;
    const head = page.response;
    const hsts = head.headers.has("strict-transport-security");
    const csp = head.headers.has("content-security-policy");
    const doh = await fetcher(
      `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=TXT`,
      { headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(PROBE_TIMEOUT_MS) },
    );
    if (!doh.ok) return null;
    const answers = (JSON.parse(await readTextCapped(doh)) as { Answer?: { data?: string }[] }).Answer ?? [];
    const spf = answers.some((a) => /v=spf1/i.test(a.data ?? ""));
    return { hsts, csp, spf };
  } catch {
    return null;
  }
}

/** Names what the edge is missing; empty when hardened. */
export function hardeningGaps(p: HardeningProbe): string[] {
  const gaps: string[] = [];
  if (!p.hsts) gaps.push("HSTS");
  if (!p.csp) gaps.push("CSP");
  if (!p.spf) gaps.push("SPF");
  return gaps;
}

/** Probe, and on a miss probe once more after a propagation delay. null = could not probe. */
export async function hardeningGapsWithRetry(
  domain: string,
  fetcher: typeof fetch = PROBE_FETCH,
  retryMs = PROBE_RETRY_MS,
): Promise<string[] | null> {
  const first = await probeHardening(domain, fetcher);
  if (first === null) return null;
  const gaps = hardeningGaps(first);
  if (gaps.length === 0) return gaps;
  await new Promise((r) => setTimeout(r, retryMs));
  const second = await probeHardening(domain, fetcher);
  if (second === null) return null;
  return hardeningGaps(second);
}

/** cf sometimes draws its result inside a `│` box; strip it so both formats match (2026-10-06). */
const unbox = (line: string) => line.replace(/^[ \t]*│/, "");

/** Custom domains only; kept for callers that predate the workers.dev leg. */
export function deployedDomains(raw: string, sessionId: string): string[] {
  return deployedHosts(raw, sessionId).custom;
}

/**
 * Pure provenance scan. Malformed records are skipped here (scanDeploys counts them for run(), which treats them as
 * unavailable evidence); a bad record never discards the deploys already found.
 * `workersDev` holds result URLs of deploys that printed no custom domain: a worker with
 * a custom domain is gated on that domain, and its workers.dev twin is the scanner's.
 */
export function deployedHosts(raw: string, sessionId: string): { custom: string[]; workersDev: string[] } {
  const { custom, workersDev } = scanDeploys(raw, sessionId);
  return { custom, workersDev };
}

/**
 * A tool_result's text and whether its shape is one the scan supports (S037 round 2). `text` is read leniently
 * (every text part coerced to a string, a non-object part skipped) so nothing the earlier scanner found is lost;
 * `readable` is false for any shape outside the supported set, which the caller counts as unavailable evidence.
 */
export function resultText(content: unknown): { text: string; readable: boolean } {
  if (typeof content === "string") return { text: content, readable: true };
  if (!Array.isArray(content)) return { text: "", readable: false };
  let readable = true;
  const texts: string[] = [];
  for (const part of content as unknown[]) {
    if (!part || typeof part !== "object" || Array.isArray(part)) { readable = false; continue; }
    const p = part as { type?: unknown; text?: unknown };
    if (p.type !== "text") continue;
    if (typeof p.text !== "string") readable = false;
    texts.push(typeof p.text === "string" ? p.text : p.text == null ? "" : String(p.text));
  }
  return { text: texts.join("\n"), readable };
}

/**
 * deployedHosts plus, for each custom domain, the id of the LAST deploy call that printed it, so
 * a clean mark can be bound to that deploy: a later redeploy of the same host is a new id and is
 * probed again (review-code 2026-10-09, row 12). `unreadable` counts the records that could not be
 * read (a line that is not JSON, a paired deploy result with unreadable content): each is evidence
 * the scan could not see, never a clean record (security P1 batch 2, S037). A bad record is counted
 * on its own and never discards the deploys already found.
 */
export function scanDeploys(raw: string, sessionId: string): { custom: string[]; workersDev: string[]; lastDeploy: Record<string, string>; unreadable: number; deployOf: Record<string, DeployOrigin> } {
  const lastDeploy: Record<string, string> = {};
  // Where each custom domain's deploy ran, so the observability check can find its wrangler config.
  const deployOf: Record<string, DeployOrigin> = {};
  const origin = new Map<string, DeployOrigin>();
  const calls = new Set<string>();
  const domains = new Set<string>();
  const devHosts = new Set<string>();
  let unreadable = 0;
  for (const line of raw.split("\n")) {
    if (!line.trim()) continue;
    let entry: any;
    try {
      entry = JSON.parse(line);
    } catch {
      unreadable++;
      continue;
    }
    // A `null` or non-object record (an array, a number, a string) is not a transcript record: it is counted as
    // unreadable evidence on its own, and it never discards the deploys already found (2026-10-13 audit,
    // finding 18; S037 final round).
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) { unreadable++; continue; }
    if (entry.sessionId !== sessionId || entry.isSidechain === true) continue;
    const blocks = entry.message?.content;
    if (!Array.isArray(blocks)) continue;
    for (const block of blocks) {
      if (!block || typeof block !== "object") continue;
      if (entry.type === "assistant" && block.type === "tool_use" && block.name === "Bash") {
        const command = block.input?.command;
        if (typeof command !== "string" || typeof block.id !== "string") continue;
        // cf (Wrangler's replacement, 2026-09-29) and CfEnv.ts pair explicitly; most cf deploys also say "deploy".
        if (DEPLOY_CALL.test(command)) {
          calls.add(block.id);
          origin.set(block.id, { command, cwd: typeof entry.cwd === "string" ? entry.cwd : undefined });
        }
      }
      if (entry.type !== "user" || block.type !== "tool_result") continue;
      const paired = calls.delete(block.tool_use_id);
      if (!paired) continue;
      // Supported shapes are a string, or an array of objects whose text parts carry string text (image and other
      // parts are skipped). Anything else (null, missing, a number, an object, a non-object part, a text part whose
      // text is not a string) is a deploy output the scan cannot read: counted as unavailable evidence. Its text is
      // still read the way the previous scanner read it (each text part coerced to a string), so a host that
      // scanner found is never discarded (S037 round 2).
      const output = resultText(block.content);
      if (!output.readable) unreadable++;
      const lines: string[] = output.text.split(/\r?\n/);
      const deployedAt = lines.findIndex((line) => /^(?:[ \t]*│[ \t]*)?Deployed .+ triggers \(\d+(?:\.\d+)? sec\)\s*$/.test(line));
      if (deployedAt < 0) continue;
      // One group per `Uploaded <name> (` line: a host belongs to the nearest preceding one, so two deploys in one
      // command each keep their own worker. Group 0 holds hosts printed before any Uploaded line.
      const workers: string[] = [];
      const groups: { custom: string[]; dev: string[] }[] = [{ custom: [], dev: [] }];
      lines.forEach((raw, idx) => {
        const line = unbox(raw);
        const uploaded = line.match(/^\s*Uploaded ([a-z0-9][a-z0-9_-]*) \(/i)?.[1];
        if (uploaded) { workers.push(uploaded); groups.push({ custom: [], dev: [] }); }
        if (idx <= deployedAt) return;
        const group = groups[groups.length - 1];
        const match = line.match(/^[ \t]{2,}([a-z0-9][a-z0-9.-]+\.[a-z]{2,})[ \t]+\(custom domain(?: - zone (?:id|name): [^)]+)?\)[ \t]*$/i);
        if (match) group.custom.push(match[1].toLowerCase());
        const url = line.match(/^[ \t]{2,}https:\/\/([a-z0-9][a-z0-9-]*\.[a-z0-9-]+\.workers\.dev)\/?[ \t]*$/i);
        if (url) group.dev.push(url[1].toLowerCase());
      });
      const base = origin.get(block.tool_use_id) ?? { command: "" };
      const origins = deployOrigins(base, workers);
      groups.forEach((g, gi) => {
        const o = gi === 0 ? base : origins[gi - 1];
        for (const d of g.custom) { domains.add(d); lastDeploy[d] = String(block.tool_use_id).replace(/[:\n]/g, "_"); deployOf[d] = o; }
        // A worker with a custom domain is gated on that domain; its workers.dev twin is the scanner's.
        if (!g.custom.length) for (const d of g.dev) { devHosts.add(d); deployOf[d] = o; }
      });
    }
  }
  return { custom: [...domains], workersDev: [...devHosts], lastDeploy, unreadable, deployOf };
}

export interface DeployOrigin { command: string; cwd?: string; worker?: string }

/** A shell command that may deploy: cf (Wrangler's replacement, 2026-09-29) and CfEnv.ts pair explicitly; most cf deploys also say "deploy". */
const DEPLOY_CALL = /deploy|wrangler|\b(?:ship|release|publish)\b|(?<![\w.-])cf\s|\bCfEnv\.ts\b/i;

/**
 * One origin per `Uploaded <name> (` line of a deploy output. One deploy keeps the whole command, its cd targets
 * included. Several deploys in one command are matched to the command's deploy statements (split on `;`, newline and
 * `||`) only when the counts agree and the statement carries its own `cd` (or no earlier statement changed directory);
 * anything else keeps just the worker name, which still finds a config under a configured root, rather than guessing
 * which directory a deploy ran in.
 */
export function deployOrigins(base: DeployOrigin, workers: string[]): DeployOrigin[] {
  if (workers.length <= 1) return workers.map((worker) => ({ ...base, worker }));
  const nameOnly = workers.map((worker): DeployOrigin => ({ command: "", worker }));
  const statements = base.command.split(/;|\n|\|\|/).map((s) => s.trim()).filter(Boolean);
  const deploys = statements.map((s, i) => ({ s, i })).filter(({ s }) => DEPLOY_CALL.test(s));
  if (deploys.length !== workers.length) return nameOnly;
  const hasCd = (s: string) => /(?:^|&&\s*)cd\s/.test(s);
  return workers.map((worker, k) => {
    const { s, i } = deploys[k];
    const dirChangedEarlier = statements.slice(0, i).some(hasCd);
    return hasCd(s) || !dirChangedEarlier ? { command: s, cwd: base.cwd, worker } : nameOnly[k];
  });
}

/** JSONC to JSON: drops // and block comments outside strings, and trailing commas. */
export function stripJsonc(src: string): string {
  let out = "";
  let inStr = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inStr) {
      out += c;
      if (c === "\\") { out += src[++i] ?? ""; continue; }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') { inStr = true; out += c; continue; }
    if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; out += "\n"; continue; }
    if (c === "/" && src[i + 1] === "*") { i += 2; while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) i++; i++; continue; }
    out += c;
  }
  return out.replace(/,(\s*[}\]])/g, "$1");
}

const KEY_SEP = "\u0000";

/** A dotted TOML key or table path split into its parts, quoted parts unquoted. null = malformed. */
function tomlPath(text: string): string[] | null {
  const parts: string[] = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    while (text[i] === " " || text[i] === "\t") i++;
    let part = "";
    if (text[i] === '"' || text[i] === "'") {
      const q = text[i++];
      while (i < n && text[i] !== q) { if (q === '"' && text[i] === "\\") i++; part += text[i++] ?? ""; }
      if (text[i] !== q) return null;
      i++;
    } else {
      while (i < n && /[A-Za-z0-9_-]/.test(text[i])) part += text[i++];
      if (!part) return null;
    }
    parts.push(part);
    while (text[i] === " " || text[i] === "\t") i++;
    if (i >= n) break;
    if (text[i] !== ".") return null;
    i++;
  }
  return parts.length ? parts : null;
}

/** Index of the first `=` outside quotes in `s` (up to a newline), or -1. */
function tomlEquals(s: string): number {
  let q: string | null = null;
  for (let i = 0; i < s.length && s[i] !== "\n"; i++) {
    const c = s[i];
    if (q) { if (c === "\\" && q === '"') i++; else if (c === q) q = null; }
    else if (c === '"' || c === "'") q = c;
    else if (c === "=") return i;
  }
  return -1;
}

/** One TOML value from `start`: its text with comments dropped (it may span lines inside brackets, braces or multi-line strings), and the index after it. Throws on a malformed value. */
function tomlValue(src: string, start: number): { text: string; end: number } {
  let i = start;
  let depth = 0;
  let out = "";
  const n = src.length;
  while (i < n) {
    const c = src[i];
    if (c === "\n" && depth === 0) break;
    if (c === "#") { while (i < n && src[i] !== "\n") i++; continue; }
    if (c === '"' || c === "'") {
      const close = src.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
      let j = i + close.length;
      for (;;) {
        if (j >= n) throw new Error("unterminated string");
        if (c === '"' && src[j] === "\\") { j += 2; continue; }
        if (close.length === 1 && src[j] === "\n") throw new Error("unterminated string");
        if (src.startsWith(close, j)) break;
        j++;
      }
      out += src.slice(i, j + close.length);
      i = j + close.length;
      continue;
    }
    if (c === "[" || c === "{") depth++;
    if (c === "]" || c === "}") depth--;
    out += c;
    i++;
  }
  if (depth !== 0) throw new Error("unbalanced brackets");
  return { text: out.trim(), end: i };
}

/** The top-level comma-separated items of an inline table's body. */
function tomlSplitTop(s: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let q: string | null = null;
  let cur = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (q) { cur += c; if (c === "\\" && q === '"') cur += s[++i] ?? ""; else if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; cur += c; continue; }
    if (c === "[" || c === "{") depth++;
    if (c === "]" || c === "}") depth--;
    if (c === "," && depth === 0) { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  if (cur.trim()) out.push(cur);
  return out;
}

/** True when an inline table sets `enabled = true` (for `observability`, also under a nested `logs`). */
function tomlInlineEnabled(text: string, isObservability: boolean): boolean {
  if (!text.startsWith("{") || !text.endsWith("}")) return false;
  for (const pair of tomlSplitTop(text.slice(1, -1))) {
    const eq = tomlEquals(pair);
    if (eq < 0) continue;
    const key = tomlPath(pair.slice(0, eq));
    const value = pair.slice(eq + 1).trim();
    if (!key) continue;
    const k = key.join(KEY_SEP);
    if (k === "enabled" && value === "true") return true;
    if (isObservability && k === ["logs", "enabled"].join(KEY_SEP) && value === "true") return true;
    if (isObservability && k === "logs" && tomlInlineEnabled(value, false)) return true;
  }
  return false;
}

/**
 * Reads a wrangler.toml's root `name` and whether Workers Logs are on, tracking the current table header so a key
 * only counts where TOML puts it: `observability.enabled` / `observability.logs.enabled` as root dotted keys, under
 * `[observability]` / `[observability.logs]`, or in an inline table. Keys under `[env.*]`, `[[services]]` and any
 * other table never count as top level. null = could not parse.
 */
function tomlObservability(src: string): { name: string | null; logsOn: boolean } | null {
  try {
    let table: string[] = [];
    let name: string | null = null;
    let logsOn = false;
    let i = 0;
    const n = src.length;
    const is = (p: string[], ...want: string[]) => p.join(KEY_SEP) === want.join(KEY_SEP);
    while (i < n) {
      const c = src[i];
      if (c === "\n" || c === "\r" || c === " " || c === "\t") { i++; continue; }
      if (c === "#") { while (i < n && src[i] !== "\n") i++; continue; }
      if (c === "[") {
        const array = src[i + 1] === "[";
        const from = i + (array ? 2 : 1);
        let q: string | null = null;
        let k = from;
        for (; k < n && src[k] !== "\n"; k++) {
          const ch = src[k];
          if (q) { if (ch === "\\" && q === '"') k++; else if (ch === q) q = null; }
          else if (ch === '"' || ch === "'") q = ch;
          else if (ch === "]") break;
        }
        if (src[k] !== "]") return null;
        const path = tomlPath(src.slice(from, k));
        if (!path) return null;
        table = path;
        k += array ? 2 : 1;
        while (k < n && src[k] !== "\n") {
          if (src[k] === "#") { while (k < n && src[k] !== "\n") k++; break; }
          if (!/\s/.test(src[k])) return null;
          k++;
        }
        i = k;
        continue;
      }
      const eq = tomlEquals(src.slice(i));
      if (eq < 0) return null;
      const key = tomlPath(src.slice(i, i + eq));
      if (!key) return null;
      const value = tomlValue(src, i + eq + 1);
      i = value.end;
      const p = [...table, ...key];
      const text = value.text;
      if (is(p, "name")) name = text.match(/^"((?:[^"\\]|\\.)*)"$/)?.[1] ?? text.match(/^'([^']*)'$/)?.[1] ?? name;
      if ((is(p, "observability", "enabled") || is(p, "observability", "logs", "enabled")) && text === "true") logsOn = true;
      if (is(p, "observability") && tomlInlineEnabled(text, true)) logsOn = true;
      if (is(p, "observability", "logs") && tomlInlineEnabled(text, false)) logsOn = true;
    }
    return { name, logsOn };
  } catch { return null; }
}

/**
 * A wrangler config's worker name and whether Workers Logs are on (`observability.enabled` or
 * `observability.logs.enabled`, top level only: `env.*` overrides are not read). A leading BOM is ignored.
 * null = could not parse.
 */
export function wranglerObservability(src: string, toml: boolean): { name: string | null; logsOn: boolean } | null {
  const text = src.replace(/^﻿/, "");
  if (toml) return tomlObservability(text);
  try {
    const cfg = JSON.parse(stripJsonc(text)) as { name?: unknown; observability?: { enabled?: unknown; logs?: { enabled?: unknown } } };
    const o = cfg?.observability;
    return { name: typeof cfg?.name === "string" ? cfg.name : null, logsOn: o?.enabled === true || o?.logs?.enabled === true };
  } catch { return null; }
}

const WRANGLER_FILES = ["wrangler.jsonc", "wrangler.json", "wrangler.toml"];

/** Per-host cache of the live page's script srcs, so several substring entries cost one fetch. */
export type PageScriptCache = Map<string, Promise<string[] | null>>;

/**
 * A page check: [] = the page passes, a list = why it does not, null = the page could not be read.
 */
export type PageCheck = (host: string, fetcher: typeof fetch, scripts: PageScriptCache) => Promise<string[] | null>;

/** A declared check resolved to a typed entry. Add a kind here, then a branch in analyticsChecksGaps. */
export type Check =
  | { kind: "page"; name: string; expects: string; run: PageCheck }
  | { kind: "wrangler-logs"; name: string; configRoots: string[] };

/** A page check that passes when some script src on the live page contains `needle` (case-insensitive). */
export function substringPageCheck(name: string, needle: string): Check {
  return {
    kind: "page", name, expects: needle,
    run: async (host, fetcher, scripts) => {
      if (!scripts.has(host)) scripts.set(host, probePageScripts(host, fetcher));
      const srcs = await scripts.get(host)!;
      if (srcs === null) return null;
      return srcs.some((s) => s.toLowerCase().includes(needle.toLowerCase())) ? [] : [`no script src contains ${needle}`];
    },
  };
}

/** The maintainer's analytics.js probe, unchanged: an `/analytics.js` script whose SOURCE matches the apex. */
const lifeosAnalyticsCheck: Check = {
  kind: "page", name: "lifeos-analytics", expects: `assets/analytics.js with SOURCE = <apex>`,
  run: async (host, fetcher) => {
    const probe = await probeAnalytics(host, fetcher);
    if (!probe) return null;
    const gaps = analyticsGaps(probe);
    return gaps.length ? [`${gaps.join("; ")} (ship assets/analytics.js with SOURCE = "${host.replace(/^www\./, "")}")`] : [];
  },
};

/**
 * The named entries of `analyticsChecks`. A new provider is one more row here; a new kind of check is a new `Check`
 * member plus its branch in analyticsChecksGaps. `entry` is the object form of the list item, or null for a bare name.
 */
export const CHECK_PRESETS: Record<string, (entry: Record<string, unknown> | null) => Check> = {
  "lifeos-analytics": () => lifeosAnalyticsCheck,
  "workers-logs": (entry) => ({
    kind: "wrangler-logs", name: "workers-logs",
    configRoots: Array.isArray(entry?.configRoots) ? (entry!.configRoots as unknown[]).filter((r): r is string => typeof r === "string" && !!r.trim()) : [],
  }),
  "plausible": () => substringPageCheck("plausible", "plausible.io/js/"),
  "google-analytics": () => substringPageCheck("google-analytics", "googletagmanager.com/gtag/js"),
  "cloudflare-web-analytics": () => substringPageCheck("cloudflare-web-analytics", "static.cloudflareinsights.com/beacon"),
  "fathom": () => substringPageCheck("fathom", "cdn.usefathom.com/script.js"),
};

/**
 * `analyticsChecks` in the gate config: a list whose entries are a preset name ("lifeos-analytics", "workers-logs",
 * "plausible", "google-analytics", "cloudflare-web-analytics", "fathom"), the object form of one (`{ name:
 * "workers-logs", configRoots: [dir, ...] }`, a root may start with `~/`), or a custom page entry `{ name, page:
 * "<script-URL substring>" }`. Absent or empty means no check runs; an install that used the analytics.js probe adds
 * "lifeos-analytics". An entry that names nothing known lands in `unknown`, never a throw.
 */
export function parseAnalyticsChecks(source: string | null): { checks: Check[]; unknown: string[] } {
  const out: { checks: Check[]; unknown: string[] } = { checks: [], unknown: [] };
  let list: unknown;
  try { list = source === null ? undefined : JSON.parse(source)?.analyticsChecks; } catch { return out; }
  if (list === undefined) return out;
  if (!Array.isArray(list)) { out.unknown.push("analyticsChecks (not a list)"); return out; }
  for (const entry of list) {
    const obj = entry && typeof entry === "object" && !Array.isArray(entry) ? entry as Record<string, unknown> : null;
    const name = typeof entry === "string" ? entry : typeof obj?.name === "string" ? obj.name : null;
    if (obj && typeof obj.page === "string" && obj.page.trim() && name?.trim()) {
      out.checks.push(substringPageCheck(name, obj.page.trim()));
    } else if (name !== null && Object.prototype.hasOwnProperty.call(CHECK_PRESETS, name)) {
      out.checks.push(CHECK_PRESETS[name](obj));
    } else {
      out.unknown.push(String(name ?? JSON.stringify(entry)).slice(0, 60));
    }
  }
  return out;
}

/** `~`, `~/x`, `$HOME`, `$HOME/x` and `${HOME}/x` mean the home directory. */
export function expandHome(p: string, home = homedir()): string {
  const m = p.match(/^(?:~|\$HOME|\$\{HOME\})(?=\/|$)(.*)$/);
  return m ? join(home, m[1]) : p;
}

/**
 * Directories to look in for the deploy's wrangler config, in order: `cd` targets in the command, the parent of
 * `--config`/`-c`, the tool cwd, then `<root>/<worker>` for each configured root (only when the worker name is known).
 * `~` and `$HOME` expand in cd targets and roots; a relative root is taken from the home directory, a relative cd
 * target from the call's cwd.
 */
export function configSearchDirs(o: DeployOrigin, configRoots: string[] = [], home = homedir()): string[] {
  const dirs: string[] = [];
  const fromCwd = (p: string) => (isAbsolute(p) ? p : join(o.cwd ?? home, p));
  for (const m of o.command.matchAll(/(?:^|[;&|]\s*)cd\s+("[^"]+"|'[^']+'|[^\s;&|]+)/g)) {
    dirs.push(fromCwd(expandHome(m[1].replace(/^["']|["']$/g, ""), home)));
  }
  for (const m of o.command.matchAll(/(?<![\w-])(?:--config|-c)[ =]("[^"]+"|'[^']+'|\S+)/g)) {
    dirs.push(join(fromCwd(expandHome(m[1].replace(/^["']|["']$/g, ""), home)), ".."));
  }
  if (o.cwd) dirs.push(o.cwd);
  if (o.worker) for (const root of configRoots) {
    const r = expandHome(root, home);
    dirs.push(join(isAbsolute(r) ? r : join(home, r), o.worker));
  }
  return dirs;
}

/**
 * The observability gap for one Workers deploy, or null when Workers Logs are on. No wrangler config found (or a
 * deploy that cannot be traced) means this is not a Workers deploy as far as the gate can tell: null, no gap. A config
 * that is found but cannot be read or parsed is a distinct gap, never a silent skip. Only the top-level
 * `observability` is read; `env.*` overrides are ignored.
 */
export function observabilityGap(
  o: DeployOrigin | undefined,
  configRoots: string[] = [],
  read: (path: string, encoding: "utf-8") => string = readFileSync,
  exists: (path: string) => boolean = existsSync,
  home = homedir(),
): string | null {
  const fix = `set "observability": { "enabled": true } in the wrangler config and redeploy`;
  if (!o) return null;
  let unreadable: string | null = null;
  for (const dir of configSearchDirs(o, configRoots, home)) {
    for (const f of WRANGLER_FILES) {
      const p = join(dir, f);
      if (!exists(p)) continue;
      let parsed: ReturnType<typeof wranglerObservability> = null;
      try { parsed = wranglerObservability(String(read(p, "utf-8")), f.endsWith(".toml")); } catch { /* counted below */ }
      if (!parsed) { unreadable ??= p; continue; }
      if (o.worker && parsed.name !== null && parsed.name !== o.worker) continue;
      return parsed.logsOn ? null : `Workers observability — worker "${o.worker ?? "unknown"}": ${p} has Workers Logs off; ${fix}`;
    }
  }
  return unreadable ? `Workers observability — worker "${o.worker ?? "unknown"}": could not parse ${unreadable}, so Workers Logs could not be checked; fix the file and redeploy` : null;
}

/** The workers-logs checks among the declared ones, for a deploy of either kind of host. */
export function workersLogsGaps(origin: DeployOrigin | undefined, declared: { checks: Check[] }, home = homedir()): string[] {
  const gaps = new Set<string>();
  for (const check of declared.checks) {
    if (check.kind !== "wrangler-logs") continue;
    const gap = observabilityGap(origin, check.configRoots, readFileSync, existsSync, home);
    if (gap) gaps.add(gap);
  }
  return [...gaps];
}

/** The script `src` values of the live page at `https://<domain>/`, or null when the page could not be read. */
export async function probePageScripts(domain: string, fetcher: typeof fetch = PROBE_FETCH): Promise<string[] | null> {
  try {
    const page = await fetchAnalyticsUrl(new URL(`https://${domain}/`), domain, fetcher);
    if (!page) return null;
    const html = (await readTextCapped(page.response)).replace(/<!--[\s\S]*?-->/g, "");
    const srcs: string[] = [];
    for (const tag of html.matchAll(/<script\b[^>]*>/gi)) {
      const src = tag[0].match(/(?:^|\s)src\s*=\s*(["'])(.*?)\1/i)?.[2];
      if (src !== undefined) srcs.push(src);
    }
    return srcs;
  } catch { return null; }
}

/** Gaps from the declared `analyticsChecks` for one custom-domain deploy; empty when nothing is declared. */
export async function analyticsChecksGaps(
  host: string,
  origin: DeployOrigin | undefined,
  projects: string,
  declared: { checks: Check[]; unknown: string[] },
  fetcher: typeof fetch = PROBE_FETCH,
  home = homedir(),
): Promise<string[]> {
  const missing: string[] = [];
  if (declared.unknown.length)
    missing.push(`analytics — deploy-registration-gate.json analyticsChecks names an unknown check: ${declared.unknown.join(", ")} (known: ${Object.keys(CHECK_PRESETS).join(", ")}, or { name, page })`);
  missing.push(...workersLogsGaps(origin, declared, home));
  const pageChecks = declared.checks.filter((c): c is Extract<Check, { kind: "page" }> => c.kind === "page");
  // Page entries are any-of: sites may use different trackers, so one passing entry satisfies the page.
  if (pageChecks.length && !analyticsOptedOut(projects, host.replace(/^www\./, ""))) {
    const scripts: PageScriptCache = new Map();
    const results = await Promise.all(pageChecks.map(async (c) => ({ c, why: await c.run(host, fetcher, scripts) })));
    if (!results.some((r) => r.why !== null && r.why.length === 0)) {
      const unread = `probe could not read https://${host}/ (unreachable, non-2xx, or redirected off-host)`;
      if (results.every((r) => r.why === null)) {
        // A probe that could not read the page proves nothing, so it is a gap, not a pass.
        missing.push(`analytics — ${unread}; fix the page, or mark the PROJECTS.md domain cell no-analytics if this host serves no pages`);
      } else {
        missing.push(`analytics — https://${host}/ passes none of the declared page checks (${results.map((r) => `${r.c.name}: ${r.why === null ? unread : r.why.join("; ")}`).join(" | ")})`);
      }
    }
  }
  return missing;
}

/**
 * Registration is matched on exact hosts, never substrings (2026-10-13 audit, finding 20):
 * `includes()` counted notexample.com, or a host named only in a comment, as registered.
 */
const HOST_TOKEN = /(?<![a-z0-9.-])([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?![a-z0-9-])/gi;

/** Hostnames PROJECTS.md names, HTML comments removed, lowercased. */
export function projectsHosts(projects: string): Set<string> {
  const text = projects.replace(/<!--[\s\S]*?-->/g, " ");
  return new Set([...text.matchAll(HOST_TOKEN)].map((m) => m[1].toLowerCase()));
}

/** Quoted string values in the inventory source, comments removed, lowercased. */
export function inventoryHosts(inventory: string): Set<string> {
  const text = stripComments(inventory);
  return new Set([...text.matchAll(/(["'`])([^"'`\s]+)\1/g)].map((m) => m[2].toLowerCase()));
}

/** An exemption prefix covers a worker name only at a word boundary: "wf-" covers "wf-a", "wf" covers "wf" and "wf-a", never "wfx". */
export function exemptionCovers(name: string, prefix: string): boolean {
  if (/[-_.]$/.test(prefix)) return name.startsWith(prefix) && name.length > prefix.length;
  return name === prefix || name.startsWith(prefix + "-");
}

export interface WorkersDevExemption { prefix: string; reason: string }

/** `workersDevExempt` from the gate config. An entry without a reason exempts nothing. */
export function parseWorkersDevExemptions(source: string | null): WorkersDevExemption[] {
  try {
    if (source === null) return [];
    const list = JSON.parse(source).workersDevExempt;
    if (!Array.isArray(list)) return [];
    return list.filter((e: any) => typeof e?.prefix === "string" && e.prefix.trim() && typeof e?.reason === "string" && e.reason.trim());
  } catch { return []; }
}

/**
 * Registration gaps for a workers.dev-only worker: PROJECTS.md row, scanner target and
 * Bunker adoption, each matched on the exact host. `inventory` or `bunkerConfigs` null =
 * that system is not installed, so its leg is not required.
 */
export function workersDevGaps(
  host: string,
  projects: string,
  inventory: string | null,
  bunkerConfigs: string | null,
  exemptions: WorkersDevExemption[],
): string[] {
  const name = host.split(".")[0];
  if (exemptions.some((e) => exemptionCovers(name, e.prefix))) return [];
  const missing: string[] = [];
  if (!projectsHosts(projects).has(host.toLowerCase())) missing.push("PROJECTS.md row");
  if (inventory !== null && !inventoryHosts(inventory).has(host.toLowerCase()))
    missing.push(`infra-inventory.ts curated target with serviceBinding (plus the scanner wrangler binding and the deploy.sh KNOWN_EXTERNAL_SERVICES entry), then redeploy the scanner`);
  if (bunkerConfigs !== null && !bunkerAdopted(host, bunkerConfigs))
    missing.push(`Bunker adoption (bunker.config.ts with url "https://${host}")`);
  return missing;
}

/** Text of every bunker.config.ts under Bunker's discovery roots; null when Bunker is not installed. */
export function readBunkerConfigs(home = homedir(), bunkerBin = lifeosPath("PULSE", "Bunker", "bin", "bunker.ts")): string | null {
  // Only "not installed" means not required. Once Bunker is installed, a discovery error
  // yields what was read (possibly nothing), so adoption is still required and a gap is
  // named, never silently skipped (2026-10-13 audit, finding 23).
  if (!existsSync(bunkerBin)) return null;
  try {
    const claude = getClaudeDir();
    // Same roots as LIFEOS/PULSE/Bunker/src/registry.ts DEFAULT_ROOTS, USER/ASSETS included
    // (2026-10-10: the home of public assets with no repo of their own).
    const roots = [join(home, "Projects"), join(home, "LocalProjects"), join(claude, "LIFEOS", "USER", "CUSTOMIZATIONS"), join(claude, "LIFEOS", "USER", "ASSETS"), join(claude, "LIFEOS"), claude, home];
    const parts: string[] = [];
    for (const root of roots) {
      if (!existsSync(root)) continue;
      let entries: string[];
      try { entries = readdirSync(root); } catch { continue; /* unreadable root: its configs adopt nothing */ }
      for (const entry of entries) {
        const config = join(root, entry, "bunker.config.ts");
        try { if (existsSync(config)) parts.push(readFileSync(config, "utf-8")); } catch { /* unreadable config: skip it */ }
      }
    }
    return parts.join("\n");
  } catch { return ""; }
}

/**
 * True when the gate config names an analytics registry, valid or not. The shipped template's
 * contract is that the leg is skipped while `project` is empty OR `files` is empty, so either key
 * absent or blank means not configured. When both keys carry a value (including a malformed one)
 * it is configured, and a bad value is then reported as invalid.
 */
export function analyticsRegistryConfigured(source: string | null): boolean {
  if (source === null) return false;
  try {
    const c = JSON.parse(source);
    if (!c || typeof c !== "object") return false;
    const projectBlank = !("project" in c) || (typeof c.project === "string" && !c.project.trim());
    const filesBlank = !("files" in c) || (Array.isArray(c.files) && c.files.length === 0);
    return !(projectBlank || filesBlank);
  } catch {
    return true; // a config file that does not parse cannot say it is unconfigured
  }
}

/**
 * True only for the shipped template's state: the one `TARGETS` export is assigned a literal empty array and
 * nothing else in the code mentions TARGETS (comments removed first), so no push or spread can fill it later.
 * A truncated, empty or dynamically built inventory is not this.
 */
export function inventoryTargetsEmpty(inventory: string): boolean {
  const code = stripComments(inventory);
  return /\bexport\s+const\s+TARGETS\b[^=;]*=\s*\[\s*\]\s*(?:;|$)/m.test(code) && (code.match(/\bTARGETS\b/g) ?? []).length === 1;
}

/**
 * The inventory text; "" (every inventory leg a gap) when it exists but cannot be read; null (leg not required)
 * when the file is absent or is still the template with an empty TARGETS.
 */
export function readInventory(path: string): string | null {
  if (!existsSync(path)) return null;
  try {
    const text = readFileSync(path, "utf-8");
    return inventoryTargetsEmpty(text) ? null : text;
  } catch { return ""; }
}

const canonicalHost = (host: string) => host.trim().toLowerCase().replace(/\.$/, "").replace(/^www\./, "");

/**
 * Every host the Bunker configs name as an app's own: each literal `url: "https://…"` host and
 * each entry of an `aliases: [...]` array, lowercased with `www.` folded into the apex (Bunker's
 * coverage identity). Comments are stripped first, so a commented-out url adopts nothing.
 */
export function bunkerHostsIn(configs: string): Set<string> {
  const hosts = new Set<string>();
  try {
    const text = stripComments(configs);
    for (const m of text.matchAll(/\burl\s*:\s*(["'`])(https?:\/\/[^"'`\s]+)\1/g)) {
      try { hosts.add(canonicalHost(new URL(m[2]).hostname)); } catch { /* not a URL: adopts nothing */ }
    }
    for (const m of text.matchAll(/\baliases\s*:\s*\[([^\]]*)\]/g)) {
      for (const a of m[1].matchAll(/(["'`])([^"'`]+)\1/g)) {
        const h = canonicalHost(a[2]);
        if (h) hosts.add(h);
      }
    }
  } catch { /* unparseable text adopts nothing */ }
  return hosts;
}

/** True when some bunker.config.ts names this host as its url host or one of its aliases. */
export function bunkerAdopted(host: string, configs: string): boolean {
  return bunkerHostsIn(configs).has(canonicalHost(host));
}

function blockedSet(): Set<string> {
  try {
    return new Set(JSON.parse(readFileSync(STATE_PATH, "utf-8")) as string[]);
  } catch {
    return new Set();
  }
}

/** Most recent state keys kept; per-turn keys would otherwise grow the file without bound. */
const STATE_MAX_KEYS = 2000;

export function recordBlocked(
  fp: string,
  stateDir = STATE_DIR,
  statePath = STATE_PATH,
  writer: (path: string, data: string) => void = writeFileSync,
): boolean {
  invariant(typeof fp === "string" && fp.includes(":") && !fp.includes("\n"), `deploy-registration state key must be "<session>:…" on one line, got ${JSON.stringify(fp)}`);
  try {
    mkdirSync(stateDir, { recursive: true });
    let s: Set<string>;
    try {
      s = new Set(JSON.parse(readFileSync(statePath, "utf-8")) as string[]);
    } catch {
      s = new Set();
    }
    s.delete(fp);
    s.add(fp); // re-adding moves the key to the newest end, so the trim below keeps it
    writer(statePath, JSON.stringify([...s].slice(-STATE_MAX_KEYS)));
    return true;
  } catch {
    return false;
  }
}

/**
 * The current turn's id: the promptId (else uuid) of the session's last real user prompt.
 * Stop-hook feedback, skill bodies and image notes arrive as isMeta user entries with the same
 * promptId, so a block's own recovery turn is the same turn and is never blocked twice.
 */
export function currentTurnId(raw: string, sessionId: string): string {
  let turn = "t0";
  for (const line of raw.split("\n")) {
    if (!line.trim()) continue;
    let entry: any;
    try {
      entry = JSON.parse(line);
    } catch {
      continue;
    }
    if (!entry || typeof entry !== "object" || entry.type !== "user" || entry.isMeta === true || entry.isSidechain === true || entry.sessionId !== sessionId) continue;
    const content = entry.message?.content;
    const isPrompt = typeof content === "string" ||
      (Array.isArray(content) && content.some((b: { type?: string }) => b?.type === "text") && !content.some((b: { type?: string }) => b?.type === "tool_result"));
    if (!isPrompt) continue;
    const id = typeof entry.promptId === "string" && entry.promptId ? entry.promptId : typeof entry.uuid === "string" ? entry.uuid : "";
    if (id) turn = id.replace(/[:\n]/g, "_");
  }
  return turn;
}

/**
 * Registration gaps for one served hostname. PROJECTS.md is checked on the apex
 * (one row per site); the scanner inventory must carry the exact hostname, as a
 * curated target `domain` or in its `aliases`, because the scanner and consumers
 * both see www.* as a distinct served host. Bunker adoption (2026-10-10) is the same leg the
 * workers.dev path has: some bunker.config.ts whose url host or `aliases` names this host, www
 * folded. `bunkerConfigs` null = Bunker is not installed, so that leg is not required.
 */
export function registrationGaps(host: string, projects: string, inventory: string | null, bunkerConfigs: string | null = null): string[] {
  const apex = host.replace(/^www\./, "");
  const missing: string[] = [];
  if (!projectsHosts(projects).has(apex.toLowerCase())) missing.push("PROJECTS.md row (+ routing alias)");
  if (inventory !== null && !inventoryHosts(inventory).has(host.toLowerCase())) {
    missing.push(
      host === apex
        ? "infra-inventory.ts curated target (then redeploy the infra-security workers)"
        : `infra-inventory.ts aliases: ["${host}"] on the ${apex} target (then redeploy the infra-security workers)`,
    );
  }
  if (bunkerConfigs !== null && !bunkerAdopted(host, bunkerConfigs)) {
    missing.push(
      `Bunker adoption (a bunker.config.ts with url "https://${apex}", or "${apex}" in an existing app's aliases; ` +
        `an asset with no repo gets its own directory under LIFEOS/USER/ASSETS/ with ISA.md + bunker.config.ts)`,
    );
  }
  return missing;
}

/** True when any PROJECTS.md line names this apex as a whole host token and opts out of the analytics registry check and the page entries of analyticsChecks (not workers-logs). */
export function analyticsOptedOut(projects: string, apex: string): boolean {
  const escapedApex = apex.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const hostToken = new RegExp(`(^|[^a-z0-9.-])${escapedApex}(?![a-z0-9.-])`, "i");
  return projects.split("\n").some((line) => {
    if (!line.trimStart().startsWith("|")) return false;
    const cells = line.split("|").slice(1, -1).map((cell) => cell.trim());
    const domainCell = cells[2];
    return domainCell !== undefined && /no-analytics/i.test(domainCell) && hostToken.test(domainCell);
  });
}

export interface AnalyticsProbe {
  scriptFound: boolean;
  /** null when no tracker script was found to check; false = fetched but SOURCE doesn't match the apex. */
  sourceMatches: boolean | null;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/** Response bodies read by the probes stop at this many bytes (2026-10-13 audit, finding 22). */
const BODY_CAP_BYTES = 2 * 1024 * 1024;

/** A response body as text, never more than `cap` bytes of it. */
export async function readTextCapped(response: Response, cap = BODY_CAP_BYTES): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (total < cap) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const take = value.subarray(0, Math.min(value.byteLength, cap - total));
      chunks.push(take);
      total += take.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return new TextDecoder().decode(buf);
}

function allowedAnalyticsHost(hostname: string, deployedHost: string): boolean {
  const alternate = deployedHost.startsWith("www.") ? deployedHost.slice(4) : `www.${deployedHost}`;
  return hostname === deployedHost || hostname === alternate;
}

/**
 * True only for a globally routable unicast address. Loopback, private, link-local,
 * CGNAT, documentation, benchmarking, multicast and reserved ranges (v4 and v6, and v4
 * carried inside v6) are refused, so a host name printed in deploy output can never
 * steer a probe at this machine or its network.
 */
export function isPublicAddress(address: string): boolean {
  const v4 = address.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const [a, b, c] = v4.slice(1, 4).map(Number);
    if (v4.slice(1).some((p) => Number(p) > 255)) return false;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a === 198 && b === 51 && c === 100) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    return true;
  }
  const v6 = address.toLowerCase().replace(/^\[|\]$/g, "").replace(/%.*$/, "");
  if (!v6.includes(":")) return false; // neither form: not an address we can vouch for
  const dotted = v6.match(/^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (dotted) {
    // v4 carried in v6 (mapped, compatible, NAT64) is judged as the v4 it carries; any other dotted tail is refused
    return ["::ffff:", "::", "0:0:0:0:0:ffff:", "64:ff9b::"].includes(dotted[1]) && isPublicAddress(dotted[2]);
  }
  if (/^::ffff:/.test(v6) || /^64:ff9b:/.test(v6)) return false; // hex-form embedded v4: not vouched
  if (v6 === "::" || v6 === "::1") return false;
  const first = parseInt(v6.split(":")[0] || "0", 16);
  if (Number.isNaN(first)) return false;
  if ((first & 0xfe00) === 0xfc00) return false; // fc00::/7 unique local
  if ((first & 0xffc0) === 0xfe80) return false; // fe80::/10 link local
  if ((first & 0xffc0) === 0xfec0) return false; // fec0::/10 site local (deprecated)
  if ((first & 0xff00) === 0xff00) return false; // multicast
  if (first === 0 || first === 0x100) return false; // ::/16 remnants, 100::/64 discard
  if (/^2001:0?db8:/.test(v6)) return false; // documentation
  return (first & 0xe000) === 0x2000; // only 2000::/3 is global unicast
}

export type HostLookup = (hostname: string) => Promise<{ address: string }[]>;

const dnsLookupAll: HostLookup = async (hostname) => {
  const { lookup } = await import("dns/promises");
  return lookup(hostname, { all: true, verbatim: true });
};

/**
 * The egress the live probes use by default: https only, and the host of each request and each
 * redirect hop is resolved ONCE, every address it answers with must be public, and the connection
 * is pinned to the checked address through SafeFetch (original Host, SNI and certificate check), so
 * a rebinding resolver cannot answer the check with one address and the connect with another
 *. Unresolvable or any non-public answer throws, which the probes read as
 * "could not probe" (a gap, never a pass).
 * `inner` replaces the network entirely (tests that never connect): the request is checked the
 * same way and then handed to it. `pin` is a test seam for the pinned path (reach a loopback test
 * server, trust a test CA); production passes neither, so only public addresses are reachable.
 */
export function publicOnlyFetch(
  lookupAll: HostLookup = dnsLookupAll,
  inner?: typeof fetch,
  pin: Pick<SafeFetchOptions, "allow" | "tls"> = {},
): typeof fetch {
  const resolve = async (host: string): Promise<string[]> => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const answers = await Promise.race([
      lookupAll(host),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("probe egress: dns timeout")), PROBE_TIMEOUT_MS); }),
    ]).finally(() => clearTimeout(timer));
    if (!Array.isArray(answers) || answers.length === 0) throw new Error("probe egress: host did not resolve");
    const addresses = answers.map((a) => a?.address);
    for (const a of addresses) {
      if (typeof a !== "string") throw new Error("probe egress: host answered with something that is not an address");
      if (!pin.allow && !isPublicAddress(a)) throw new Error("probe egress: host resolves to a non-public address");
    }
    return addresses as string[];
  };
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    if (url.protocol !== "https:") throw new Error("probe egress: https only");
    if (inner) {
      await resolve(url.hostname.replace(/^\[|\]$/g, ""));
      return inner(input as never, init);
    }
    return safeFetch(input, init ?? {}, { resolve, httpsOnly: true, timeoutMs: PROBE_TIMEOUT_MS * 2, ...pin });
  }) as typeof fetch;
}

const PROBE_FETCH = publicOnlyFetch();

async function fetchAnalyticsUrl(
  initialUrl: URL,
  deployedHost: string,
  fetcher: typeof fetch,
  method: "GET" | "HEAD" = "GET",
  acceptAuthWall = false,
): Promise<{ response: Response; finalUrl: URL } | null> {
  let url = initialUrl;
  for (let redirects = 0; redirects <= 3; redirects++) {
    if (url.protocol !== "https:" || url.port !== "" || url.username || url.password) return null;
    if (!allowedAnalyticsHost(url.hostname, deployedHost)) return null;
    const response = await fetcher(url, {
      method,
      redirect: "manual",
      signal: AbortSignal.timeout(PROBE_TIMEOUT_MS),
    });
    if (!REDIRECT_STATUSES.has(response.status)) {
      const authWall = acceptAuthWall && (response.status === 401 || response.status === 403);
      return response.ok || authWall ? { response, finalUrl: url } : null;
    }
    if (redirects === 3) return null;
    const location = response.headers.get("location");
    if (!location) return null;
    url = new URL(location, url);
  }
  return null;
}

function stripComments(source: string): string {
  let result = "";
  let quote: "'" | '"' | "`" | null = null;
  for (let i = 0; i < source.length; i++) {
    const char = source[i];
    const next = source[i + 1];
    if (quote) {
      result += char;
      if (char === "\\" && i + 1 < source.length) result += source[++i];
      else if (char === quote) quote = null;
      continue;
    }
    if (char === "'" || char === '"' || char === "`") {
      quote = char;
      result += char;
    } else if (char === "/" && next === "/") {
      while (i < source.length && source[i] !== "\n") i++;
      result += "\n";
    } else if (char === "/" && next === "*") {
      i += 2;
      while (i < source.length && !(source[i] === "*" && source[i + 1] === "/")) i++;
      i++;
    } else {
      result += char;
    }
  }
  return result;
}

/** Live probe: does the deployed page reference an analytics tracker, and does its SOURCE match the apex? Null on any error (fail open). */
export async function probeAnalytics(
  domain: string,
  fetcher: typeof fetch = PROBE_FETCH,
): Promise<AnalyticsProbe | null> {
  try {
    const page = await fetchAnalyticsUrl(new URL(`https://${domain}/`), domain, fetcher);
    if (!page) return null;
    const html = (await readTextCapped(page.response)).replace(/<!--[\s\S]*?-->/g, "");
    let trackerUrl: URL | null = null;
    for (const tag of html.matchAll(/<script\b[^>]*>/gi)) {
      const src = tag[0].match(/(?:^|\s)src\s*=\s*(["'])(.*?)\1/i)?.[2];
      if (src === undefined) continue;
      const resolved = new URL(src, page.finalUrl);
      if (resolved.pathname.endsWith("/analytics.js")) {
        trackerUrl = resolved;
        break;
      }
    }
    if (!trackerUrl) return { scriptFound: false, sourceMatches: null };
    if (trackerUrl.protocol !== "https:" || !allowedAnalyticsHost(trackerUrl.hostname, domain)) {
      return { scriptFound: true, sourceMatches: null };
    }
    const tracker = await fetchAnalyticsUrl(trackerUrl, domain, fetcher);
    if (!tracker) return { scriptFound: true, sourceMatches: null };
    const trackerSrc = stripComments(await readTextCapped(tracker.response));
    const apex = domain.replace(/^www\./, "");
    const sourceMatch = trackerSrc.match(/(?:\b(?:const|let|var)\s+)?\bSOURCE\s*=\s*(['"])(.*?)\1/);
    return { scriptFound: true, sourceMatches: sourceMatch ? sourceMatch[2] === apex : false };
  } catch {
    return null;
  }
}

/** Names what's wrong with the analytics wiring on this probe result; empty when fine. */
export function analyticsGaps(p: AnalyticsProbe): string[] {
  if (!p.scriptFound) return ["analytics tracker script not found in page head"];
  if (p.sourceMatches === false) return ["analytics tracker SOURCE does not match the domain's apex"];
  // Unverified is not verified: an off-host, non-https or unreadable tracker proves nothing
  // (2026-10-13 audit, finding 21).
  if (p.sourceMatches !== true) return ["analytics tracker SOURCE could not be verified (tracker off-host, not https, or unreadable)"];
  return [];
}

export interface AnalyticsRegistryConfig {
  project: string;
  files: { path: string; label: string; enclosingObject?: string }[];
}
export interface AnalyticsRegistryFile {
  label: string;
  enclosingObject?: string;
  source: string;
}

/** Absent or invalid USER config skips only the registry leg. */
export function parseAnalyticsRegistryConfig(source: string | null): AnalyticsRegistryConfig | null {
  try {
    if (source === null) return null;
    const config = JSON.parse(source);
    if (typeof config.project !== "string" || !config.project.trim() || !Array.isArray(config.files) || !config.files.length) return null;
    for (const file of config.files) {
      if (typeof file.path !== "string" || !file.path || file.path.startsWith("/") || file.path.split(/[\\/]/).includes("..") ||
          typeof file.label !== "string" || !file.label.trim() ||
          (file.enclosingObject !== undefined && (typeof file.enclosingObject !== "string" || !/^[A-Za-z_$][\w$]*$/.test(file.enclosingObject)))) return null;
    }
    return config;
  } catch { return null; }
}

/** Resolve the configured exact projects-table row; home is injected. */
export function resolveAnalyticsRegistryDir(projects: string, project: string, home: string): string | null {
  for (const line of projects.split("\n")) {
    if (!line.trimStart().startsWith("|")) continue;
    const cells = line.split("|").slice(1, -1).map(cell => cell.trim());
    if (cells[0]?.replace(/^\*\*|\*\*$/g, "") !== project) continue;
    const path = cells[1]?.match(/^\x60([^\x60]+)\x60$/)?.[1];
    if (path) return path.startsWith("~/") ? join(home, path.slice(2)) : path;
  }
  return null;
}

/** Injected I/O: absent repo skips; absent file is a gap; read errors skip the leg. */
export function readAnalyticsRegistryFiles(
  dir: string | null, config: AnalyticsRegistryConfig | null,
  reader: (path: string, encoding: "utf-8") => string,
  exists: (path: string) => boolean,
): AnalyticsRegistryFile[] | null {
  try {
    if (config === null || dir === null || !exists(dir)) return null;
    return config.files.map(file => ({ label: file.label, enclosingObject: file.enclosingObject,
      source: exists(join(dir, file.path)) ? reader(join(dir, file.path), "utf-8") : "" }));
  } catch { return null; }
}

/** Exact quoted values excluding comments and unrelated objects. */
export function analyticsRegistryGaps(apex: string, files: AnalyticsRegistryFile[] | null): string[] {
  try {
    if (files === null) return [];
    const quotedLiteral = (source: string): boolean => {
      const escaped = apex.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      return new RegExp(`(["'])${escaped}\\1`).test(source);
    };
    const enclosingObjectBody = (source: string, name: string): string | null => {
      const clean = stripComments(source);
      const escapedName = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const nameIndex = clean.search(new RegExp("(?<![\\w$])" + escapedName + "(?![\\w$])"));
      if (nameIndex < 0) return null;
      const equalsIndex = clean.indexOf("=", nameIndex);
      const openIndex = equalsIndex < 0 ? -1 : clean.indexOf("{", equalsIndex);
      if (openIndex < 0) return null;
      let depth = 0;
      let quote: "'" | '"' | "`" | null = null;
      for (let i = openIndex; i < clean.length; i++) {
        const char = clean[i];
        if (quote) {
          if (char === "\\") i++;
          else if (char === quote) quote = null;
        } else if (char === "'" || char === '"' || char === "`") {
          quote = char;
        } else if (char === "{") {
          depth++;
        } else if (char === "}" && --depth === 0) {
          return clean.slice(openIndex + 1, i);
        }
      }
      return null;
    };
    return files.filter(file => {
      const source = file.enclosingObject ? enclosingObjectBody(file.source, file.enclosingObject) : stripComments(file.source);
      return source === null || !quotedLiteral(source);
    }).map(file => file.label);
  } catch { return []; }
}

export interface AnalyticsLeg {
  /** analyticsRegistryConfigured(): false skips the registry leg, the shipped state. */
  configured: boolean;
  registryFiles: AnalyticsRegistryFile[] | null;
  registryUnavailable: string | null;
}

/**
 * Reads the gate config into the analytics registry leg. Not configured skips the leg; configured but unusable is a
 * gap (2026-10-13 audit, finding 23). A config that exists but cannot be read cannot say it is unconfigured, so it
 * counts as configured. The page checks are separate: they run only from `analyticsChecks`.
 */
export function loadAnalyticsLeg(projects: string, configPath = REGISTRY_CONFIG, home = homedir()): AnalyticsLeg {
  const leg: AnalyticsLeg = { configured: false, registryFiles: null, registryUnavailable: null };
  try {
    const raw = existsSync(configPath) ? readFileSync(configPath, "utf-8") : null;
    const config = parseAnalyticsRegistryConfig(raw);
    leg.configured = analyticsRegistryConfigured(raw);
    if (leg.configured) {
      if (!config) leg.registryUnavailable = "the analytics registry config in deploy-registration-gate.json is invalid";
      else {
        const dir = resolveAnalyticsRegistryDir(projects, config.project, home);
        leg.registryFiles = readAnalyticsRegistryFiles(dir, config, readFileSync, existsSync);
        if (leg.registryFiles === null) leg.registryUnavailable = `the ${config.project} registry repo is missing from PROJECTS.md or unreadable`;
      }
    }
  } catch {
    if (existsSync(configPath)) { leg.configured = true; leg.registryUnavailable = "deploy-registration-gate.json could not be read"; }
  }
  return leg;
}

/** The registry check for one deployed host; empty when no registry is configured or the host opted out in PROJECTS.md. */
export function analyticsRegistryLegGaps(host: string, projects: string, leg: AnalyticsLeg): string[] {
  const apex = host.replace(/^www\./, "");
  if (!leg.configured || analyticsOptedOut(projects, apex)) return [];
  const missing: string[] = [];
  if (leg.registryUnavailable) missing.push(`Analytics registries could not be checked: ${leg.registryUnavailable}`);
  const registryGaps = analyticsRegistryGaps(apex, leg.registryFiles);
  if (registryGaps.length) missing.push(`Analytics registries missing "${apex}": ${registryGaps.join(", ")} (then redeploy the analytics registry)`);
  return missing;
}

/**
 * The block text for a custom-domain deploy. Registration or hardening gaps keep the original wording; when the only
 * gaps are from the declared analytics and logs checks the text names those instead of a missing registration.
 */
export function customDomainReason(host: string, registrationAndHardening: string[], checks: string[]): string {
  const again = `Fires once per turn, and again at the end of every later turn until the check comes back clean.`;
  if (registrationAndHardening.length === 0) {
    return `DEPLOY CHECK FAILED. This session deployed a worker with the custom domain "${host}", and a check declared in ` +
      `analyticsChecks (or the analytics registry config) in USER/CONFIG/deploy-registration-gate.json found: ${checks.join(" AND ")}. ` +
      `Fix each one, or remove the entry from the config if it does not apply to this host, then restate. ${again}`;
  }
  return `UNREGISTERED PUBLIC DEPLOY. This session deployed a worker with the custom domain ` +
    `"${host}", but it is not fully registered/hardened: ${[...registrationAndHardening, ...checks].join(" AND ")}. Every public site is registered in the same ` +
    `motion as its deploy: add the missing registration(s), run ` +
    `\`bunker adopt\` + \`bunker sync-cloud --deploy\` if not yet adopted (where Bunker is installed; it is not in the public release payload), then restate. ${again}`;
}

/** The block text for workers.dev workers: original wording when any registration gap exists, a logs-specific one when only checks failed. */
export function workersDevReason(gaps: { h: string; missing: string[]; checks: string[] }[]): string {
  if (gaps.every((g) => g.missing.length === 0)) {
    return `WORKERS CHECK FAILED. This session deployed workers.dev worker(s) and a check declared in analyticsChecks in ` +
      `USER/CONFIG/deploy-registration-gate.json found: ${gaps.map((g) => `"${g.h}" ${g.checks.join(" AND ")}`).join("; ")}. ` +
      `Fix each one, or remove the entry from the config if it does not apply, then restate. ` +
      `Fires once per turn, and again at the end of every later turn until every host is clean.`;
  }
  return `UNCLASSIFIED PUBLIC WORKER. This session deployed workers.dev worker(s) that answer on the public internet but are not ` +
    `enrolled. Fix it in this turn by enrolling or exempting each one: ${gaps.map((g) => `"${g.h}" missing ${[...g.missing, ...g.checks].join(" AND ")}`).join("; ")}. A public endpoint gets every missing registration; a worker that needs none (bearer-gated fleet, internal-only) gets a ` +
    `\`workersDevExempt\` entry {prefix, reason} in USER/CONFIG/deploy-registration-gate.json. Atlas picks it up on its own. ` +
    `Fires once per turn, and again at the end of every later turn until every host is enrolled or exempt.`;
}

/**
 * TranscriptParser answers a read error with an empty transcript, so empty text is evidence only
 * when the file really is an empty file; anything else (missing, not a file, unreadable bytes) throws.
 */
function assertTranscriptEmpty(path: unknown): void {
  if (typeof path !== "string" || !path) throw new Error("no transcript path, so deployment evidence is unavailable");
  let size: number;
  try {
    const st = statSync(path);
    if (!st.isFile()) throw new Error("not a file");
    size = st.size;
  } catch (err) {
    throw new Error(`transcript unreadable (${(err as Error)?.code ?? (err as Error)?.message ?? "error"}), so deployment evidence is unavailable`);
  }
  if (size > 0) throw new Error("transcript has content but could not be parsed, so deployment evidence is unavailable");
}

export async function run(
  input: NonNullable<Awaited<ReturnType<typeof readHookInput>>>,
): Promise<object | null> {
  // Hosts this turn's paired deploy calls printed; set once the scan has found any, so an
  // error after that point is a deployment that could not be evaluated.
  let detected: string[] = [];
  // Discovery is an enforce gate (security P1 batch 2, S037): a transcript that cannot be read
  // is deployment evidence that is unavailable, never a clean turn, so it holds the stop once
  // with the reason. The re-stop right after passes (the harness loop guard), so a persistent
  // read failure costs one retry per turn, never a wedge. Records the scan could not read (a line
  // that is not JSON, a paired deploy result with unreadable content) are the same: the deploys that
  // were found are still checked first, and then the stop is held once for what could not be seen.
  const found = await runGate("enforce", "DeployRegistrationGate", async () => {
    const parsed = await parseTranscriptFromInput(input);
    if (!parsed.raw) assertTranscriptEmpty(input.transcript_path);
    return { t: parsed, ...scanDeploys(parsed.raw, input.session_id) };
  });
  const stopActive = (input as { stop_hook_active?: unknown }).stop_hook_active === true;
  const unavailable = found.status === "failed" ? found.reason
    : found.value.unreadable > 0 ? `${found.value.unreadable} transcript record(s) could not be read.` : null;
  const hold = (): object | null => (unavailable === null || stopActive ? null : {
    decision: "block",
    reason: `DEPLOY EVIDENCE UNAVAILABLE. ${unavailable} The session transcript could not be read in full, so this turn's deploys ` +
      `were never all checked for registration and hardening. If this turn deployed a public site, confirm its PROJECTS.md row, ` +
      `analytics, edge hardening and Bunker adoption, then restate.`,
  });
  if (found.status === "failed") return hold();
  try {
    const { t, custom: domains, workersDev, lastDeploy, deployOf } = found.value;
    if (domains.length === 0 && workersDev.length === 0) return hold();
    detected = [...domains, ...workersDev];

    const projects = existsSync(PROJECTS_MD) ? readFileSync(PROJECTS_MD, "utf-8") : "";
    // Optional customization: absent file → check not required on this install.
    const inventory = readInventory(INVENTORY_TS);
    const analyticsLeg = loadAnalyticsLeg(projects);
    // Declared `analyticsChecks`; absent, empty or an unreadable config declares none.
    let gateConfigRaw: string | null = null;
    try { gateConfigRaw = existsSync(REGISTRY_CONFIG) ? readFileSync(REGISTRY_CONFIG, "utf-8") : null; } catch { /* none declared */ }
    const analyticsChecks = parseAnalyticsChecks(gateConfigRaw);
    const seen = blockedSet();
    const sid = (input as { session_id?: string }).session_id ?? "s";
    // 2026-10-09 (rule-enforcer audit): state is keyed per TURN, not per session. A host with
    // gaps blocks once in each turn until a check comes back clean. A clean host is marked clean
    // for the deploy that printed it (review-code row 12): a later redeploy of the same host is a
    // new deploy id, so it is probed again, at most once per turn.
    const turn = currentTurnId(t.raw, sid);
    // Read once per run, shared by both legs. null = Bunker not installed: adoption not required.
    let bunkerConfigsCache: string | null | undefined;
    const bunkerConfigsOnce = () => (bunkerConfigsCache === undefined ? (bunkerConfigsCache = readBunkerConfigs()) : bunkerConfigsCache);

    for (const d of domains) {
      const cleanKey = `${sid}:clean:${d}:${lastDeploy[d] ?? "unknown"}`;
      if (seen.has(cleanKey)) continue;
      const fp = `${sid}:${turn}:${d}`;
      if (seen.has(fp)) continue;
      // Registration and hardening gaps keep their own wording; the declared analytics and logs checks are reported apart.
      const missing: string[] = registrationGaps(d, projects, inventory, bunkerConfigsOnce());
      const checkGaps = [...analyticsRegistryLegGaps(d, projects, analyticsLeg), ...await analyticsChecksGaps(d, deployOf[d], projects, analyticsChecks)];

      if (existsSync(SWEEP_TOOL)) {
        const gaps = await hardeningGapsWithRetry(d);
        if (gaps === null)
          missing.push(`edge hardening — live probe could not complete (HEAD https://${d}/ or the DoH SPF lookup failed); rerun once the site answers`);
        else if (gaps.length)
          missing.push(`edge hardening — live probe missing ${gaps.join("+")}; run \`${SWEEP_CMD}\` (idempotent, account-wide)`);
      }
      if (missing.length || checkGaps.length) {
        // A failed state write never cancels a block already decided; it only means the
        // next turn probes again (2026-10-13 audit, finding 19).
        recordBlocked(fp);
        return { decision: "block", reason: customDomainReason(d, missing, checkGaps) };
      }
      recordBlocked(cleanKey); // best effort: a failed write only means one more probe next turn
    }

    // workers.dev-only workers (2026-10-06, a worker shipped unenrolled): one block for
    // every gap this turn, so a fleet deploy asks once, not once per worker; it asks again
    // next turn while any gap remains.
    const fresh = workersDev.filter((h) => !seen.has(`${sid}:${turn}:${h}`));
    if (fresh.length) {
      const bunkerConfigs = bunkerConfigsOnce();
      const exemptions = parseWorkersDevExemptions(existsSync(REGISTRY_CONFIG) ? readFileSync(REGISTRY_CONFIG, "utf-8") : null);
      // workers-logs applies to workers.dev deploys too; page entries are for custom domains only.
      const gaps = fresh
        .map((h) => ({ h, missing: workersDevGaps(h, projects, inventory, bunkerConfigs, exemptions), checks: workersLogsGaps(deployOf[h], analyticsChecks) }))
        .filter((g) => g.missing.length || g.checks.length);
      if (gaps.length) {
        for (const g of gaps) recordBlocked(`${sid}:${turn}:${g.h}`); // best effort: the block stands either way (finding 19)
        return { decision: "block", reason: workersDevReason(gaps) };
      }
    }
    return hold();
  } catch (err) {
    if ((err as Error)?.name === "InvariantViolation") throw err;
    // Once a deploy was found, an error means its registration and hardening were never
    // checked: hold the stop once. The re-stop right after this block passes (the harness
    // loop guard), so a persistent error costs one retry, never a wedge.
    // Before any deploy was found, only unreadable evidence holds the stop (S037).
    console.error("[DeployRegistrationGate] error:", err);
    if (stopActive) return null;
    if (!detected.length) return hold();
    const hostList = detected.slice(0, 5).map((h) => `"${h}"`).join(", ") + (detected.length > 5 ? ` and ${detected.length - 5} more` : "");
    return {
      decision: "block",
      reason:
        `DEPLOY REGISTRATION UNCHECKED. This session deployed ${hostList}, but the registration and hardening check failed ` +
        `(${String((err as Error)?.name ?? "error")}: ${String((err as Error)?.message ?? err).slice(0, 160)}). ` +
        `Confirm each host has its PROJECTS.md row, analytics, edge hardening and Bunker adoption, or fix what broke the check, then restate.`,
    };
  }
}

// Standalone shim
if (import.meta.main) {
  (async () => {
    const input = await readHookInput();
    if (!input) process.exit(0);
    const d = await run(input);
    if (d) console.log(JSON.stringify(d));
    process.exit(0);
  })();
}
