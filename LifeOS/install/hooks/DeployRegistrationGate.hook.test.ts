import { describe, expect, test } from "bun:test";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import {
  analyticsChecksGaps,
  analyticsRegistryConfigured,
  analyticsRegistryLegGaps,
  configSearchDirs,
  loadAnalyticsLeg,
  parseAnalyticsChecks,
  readInventory,
  registrationGaps,
  scanDeploys,
  stripJsonc,
  workersDevGaps,
  wranglerObservability,
  type AnalyticsLeg,
  type DeployOrigin,
} from "./DeployRegistrationGate.hook";

const TEMPLATE = join(import.meta.dir, "..", "USER", "CUSTOMIZATIONS", "WORKFLOWS", "Shared", "infra-inventory.ts");
const SHIPPED_CONFIG = join(import.meta.dir, "..", "USER", "CONFIG", "deploy-registration-gate.json");

const PROJECTS = "- **site** — live at shop.google.com\n";
const NO_REGISTRY: AnalyticsLeg = { configured: false, registryFiles: null, registryUnavailable: null };
const CAN_CHMOD = process.platform !== "win32" && process.getuid?.() !== 0;

/** Runs fn with a temp file holding `content`; the directory is removed afterwards. */
function withFile<T>(name: string, content: string, fn: (path: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "drg-test-"));
  try {
    const path = join(dir, name);
    writeFileSync(path, content);
    return fn(path);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** A fetcher serving fixed bodies by pathname (404 for anything else) and recording every request. */
function siteFetcher(bodies: Record<string, string>): { fetcher: typeof fetch; calls: string[] } {
  const calls: string[] = [];
  const fetcher = (async (input: string | URL | Request) => {
    const url = new URL(String(input));
    calls.push(url.pathname);
    const body = bodies[url.pathname];
    return body === undefined ? new Response("not found", { status: 404 }) : new Response(body, { status: 200 });
  }) as typeof fetch;
  return { fetcher, calls };
}

const NO_FETCH = (async () => { throw new Error("no request expected"); }) as unknown as typeof fetch;
const page = (...srcs: string[]) => `<html><head>${srcs.map((s) => `<script src="${s}"></script>`).join("")}</head></html>`;
const declare = (...list: unknown[]) => parseAnalyticsChecks(JSON.stringify({ analyticsChecks: list }));
const NO_ORIGIN: DeployOrigin = { command: "./deploy.sh" };

describe("analyticsRegistryConfigured", () => {
  test("shipped gate config and an absent config are not configured", () => {
    expect(analyticsRegistryConfigured(readFileSync(SHIPPED_CONFIG, "utf-8"))).toBe(false);
    expect(analyticsRegistryConfigured(null)).toBe(false);
  });

  test("project and files both set is configured", () => {
    expect(analyticsRegistryConfigured(`{"project":"site","files":[{"path":"a.ts","label":"reg"}]}`)).toBe(true);
  });

  test("malformed JSON is configured, so the problem is reported", () => {
    expect(analyticsRegistryConfigured(`{"project": "site", `)).toBe(true);
  });

  test("project set with files [] is not configured", () => {
    expect(analyticsRegistryConfigured(`{"project":"site","files":[]}`)).toBe(false);
  });
});

describe("loadAnalyticsLeg", () => {
  test("no config file: leg is off", () => {
    expect(loadAnalyticsLeg(PROJECTS, join(tmpdir(), "drg-no-such-config.json")).configured).toBe(false);
  });

  test("shipped config: leg is off", () => {
    expect(loadAnalyticsLeg(PROJECTS, SHIPPED_CONFIG).configured).toBe(false);
  });

  test("project set with files []: leg is off", () => {
    withFile("gate.json", `{"project":"site","files":[]}`, (path) => {
      expect(loadAnalyticsLeg(PROJECTS, path).configured).toBe(false);
    });
  });

  test("populated config whose registry repo is not in PROJECTS.md: leg is on and unavailable is a gap", () => {
    withFile("gate.json", `{"project":"site","files":[{"path":"a.ts","label":"reg"}]}`, (path) => {
      const leg = loadAnalyticsLeg(PROJECTS, path);
      expect(leg.configured).toBe(true);
      expect(leg.registryUnavailable).toContain("missing from PROJECTS.md");
    });
  });

  test("malformed config: leg is on and invalid is a gap", () => {
    withFile("gate.json", `{"project": "site", `, (path) => {
      const leg = loadAnalyticsLeg(PROJECTS, path);
      expect(leg.configured).toBe(true);
      expect(leg.registryUnavailable).toContain("invalid");
    });
  });

  test.skipIf(!CAN_CHMOD)("config that exists but cannot be read (mode 000): leg is on and unreadable is a gap", () => {
    withFile("gate.json", `{"project":"","files":[]}`, (path) => {
      chmodSync(path, 0o000);
      try {
        const leg = loadAnalyticsLeg(PROJECTS, path);
        expect(leg.configured).toBe(true);
        expect(leg.registryUnavailable).toContain("could not be read");
      } finally {
        chmodSync(path, 0o600);
      }
    });
  });
});

describe("analytics registry leg", () => {
  const files = [{ label: "reg", source: `export const SITES = { "other.google.com": 1 };` }];

  test("not configured: no gap", () => {
    expect(analyticsRegistryLegGaps("shop.google.com", PROJECTS, NO_REGISTRY)).toEqual([]);
  });

  test("configured: a host missing from the registry file is a gap", () => {
    const gaps = analyticsRegistryLegGaps("shop.google.com", PROJECTS, { configured: true, registryFiles: files, registryUnavailable: null });
    expect(gaps.join(" ")).toContain(`Analytics registries missing "shop.google.com": reg`);
  });

  test("configured: a host that is listed is no gap", () => {
    const listed = [{ label: "reg", source: `export const SITES = { "shop.google.com": 1 };` }];
    expect(analyticsRegistryLegGaps("shop.google.com", PROJECTS, { configured: true, registryFiles: listed, registryUnavailable: null })).toEqual([]);
  });

  test("configured: a registry that cannot be checked is a gap", () => {
    const gaps = analyticsRegistryLegGaps("shop.google.com", PROJECTS, { configured: true, registryFiles: null, registryUnavailable: "the registry repo is missing" });
    expect(gaps.join(" ")).toContain("Analytics registries could not be checked: the registry repo is missing");
  });

  test("configured: the no-analytics PROJECTS.md cell skips the leg", () => {
    const projects = "| **site** | `~/Projects/site` | shop.google.com no-analytics |\n";
    expect(analyticsRegistryLegGaps("shop.google.com", projects, { configured: true, registryFiles: files, registryUnavailable: null })).toEqual([]);
  });

  test("registry configured but analyticsChecks absent: registry gaps reported, no page probe", async () => {
    const leg: AnalyticsLeg = { configured: true, registryFiles: files, registryUnavailable: null };
    const { fetcher, calls } = siteFetcher({ "/": page() });
    expect(analyticsRegistryLegGaps("shop.google.com", PROJECTS, leg).length).toBe(1);
    expect(await analyticsChecksGaps("shop.google.com", NO_ORIGIN, PROJECTS, parseAnalyticsChecks(`{"project":"site","files":[{"path":"a.ts","label":"reg"}]}`), fetcher)).toEqual([]);
    expect(calls).toEqual([]);
  });
});

describe("analyticsChecks: parsing", () => {
  test("shipped config declares nothing", () => {
    expect(parseAnalyticsChecks(readFileSync(SHIPPED_CONFIG, "utf-8"))).toEqual({ checks: [], unknown: [] });
  });

  test("absent key, absent file, empty list and unparseable file declare nothing", () => {
    for (const src of [null, `{}`, `{"analyticsChecks":[]}`, `not json`]) {
      expect(parseAnalyticsChecks(src)).toEqual({ checks: [], unknown: [] });
    }
  });

  test("entries resolve to typed checks", () => {
    const { checks, unknown } = declare("lifeos-analytics", "plausible", { name: "stats", page: "stats.google.com/t.js" }, "workers-logs", { name: "workers-logs", configRoots: ["~/a", 3, ""] });
    expect(unknown).toEqual([]);
    expect(checks.map((c) => `${c.kind}:${c.name}`)).toEqual(["page:lifeos-analytics", "page:plausible", "page:stats", "wrangler-logs:workers-logs", "wrangler-logs:workers-logs"]);
    expect(checks[3]).toMatchObject({ configRoots: [] });
    expect(checks[4]).toMatchObject({ configRoots: ["~/a"] });
  });

  test("an unknown name, a bad entry and a non-list are collected, never thrown", () => {
    expect(declare("nope", 7, { page: "x" }, null).unknown.length).toBe(4);
    expect(parseAnalyticsChecks(`{"analyticsChecks":"plausible"}`).unknown.length).toBe(1);
  });
});

describe("analyticsChecks: page entries (any-of)", () => {
  const HOST = "shop.google.com";
  const run = (declared: ReturnType<typeof declare>, fetcher: typeof fetch, projects = PROJECTS) =>
    analyticsChecksGaps(HOST, NO_ORIGIN, projects, declared, fetcher);

  test("nothing declared: nothing runs and nothing is fetched", async () => {
    expect(await run(parseAnalyticsChecks(null), NO_FETCH)).toEqual([]);
  });

  test("lifeos-analytics: an analytics.js script with a matching SOURCE passes", async () => {
    const { fetcher } = siteFetcher({ "/": page("/assets/analytics.js"), "/assets/analytics.js": `const SOURCE = "${HOST}";` });
    expect(await run(declare("lifeos-analytics"), fetcher)).toEqual([]);
  });

  test("lifeos-analytics: no tracker script is a gap with the fix", async () => {
    const { fetcher } = siteFetcher({ "/": page("/app.js") });
    const gaps = await run(declare("lifeos-analytics"), fetcher);
    expect(gaps.length).toBe(1);
    expect(gaps[0]).toContain("passes none of the declared page checks");
    expect(gaps[0]).toContain("lifeos-analytics: analytics tracker script not found");
    expect(gaps[0]).toContain(`ship assets/analytics.js with SOURCE = "${HOST}"`);
  });

  test("lifeos-analytics: a tracker whose SOURCE is another host is a gap", async () => {
    const { fetcher } = siteFetcher({ "/": page("/assets/analytics.js"), "/assets/analytics.js": `const SOURCE = "other.google.com";` });
    expect((await run(declare("lifeos-analytics"), fetcher)).join(" ")).toContain("SOURCE does not match the domain's apex");
  });

  test("presets: each matches its own script URL and not another's", async () => {
    const urls: Record<string, string> = {
      "plausible": "https://plausible.io/js/script.js",
      "google-analytics": "https://www.googletagmanager.com/gtag/js?id=G-TEST",
      "cloudflare-web-analytics": "https://static.cloudflareinsights.com/beacon.min.js",
      "fathom": "https://cdn.usefathom.com/script.js",
    };
    for (const [name, url] of Object.entries(urls)) {
      const { fetcher } = siteFetcher({ "/": page(url) });
      expect(await run(declare(name), fetcher)).toEqual([]);
      for (const other of Object.keys(urls).filter((n) => n !== name)) {
        expect((await run(declare(other), fetcher)).join(" ")).toContain(`${other}: no script src contains`);
      }
    }
  });

  test("a preset that is only named in page text, not a script src, does not match", async () => {
    const { fetcher } = siteFetcher({ "/": `<html><body>we use plausible.io/js/ soon</body></html>` });
    expect((await run(declare("plausible"), fetcher)).length).toBe(1);
  });

  test("custom entry: matches by its substring", async () => {
    const { fetcher } = siteFetcher({ "/": page("https://stats.google.com/t.js") });
    expect(await run(declare({ name: "stats", page: "stats.google.com/t.js" }), fetcher)).toEqual([]);
    expect((await run(declare({ name: "stats", page: "stats.google.com/other.js" }), fetcher)).join(" ")).toContain("stats: no script src contains stats.google.com/other.js");
  });

  test("any-of: one matching entry among several passes", async () => {
    const { fetcher } = siteFetcher({ "/": page("https://plausible.io/js/script.js") });
    expect(await run(declare("fathom", "plausible", { name: "stats", page: "stats.google.com/t.js" }), fetcher)).toEqual([]);
    expect(await run(declare("lifeos-analytics", "plausible"), fetcher)).toEqual([]);
  });

  test("any-of: no entry matching is one gap naming every expected tracker", async () => {
    const { fetcher } = siteFetcher({ "/": page("/app.js") });
    const gaps = await run(declare("fathom", "plausible"), fetcher);
    expect(gaps.length).toBe(1);
    expect(gaps[0]).toContain(HOST);
    expect(gaps[0]).toContain("fathom");
    expect(gaps[0]).toContain("plausible");
  });

  test("several substring entries cost one page fetch", async () => {
    const { fetcher, calls } = siteFetcher({ "/": page("/app.js") });
    await run(declare("fathom", "plausible", "google-analytics"), fetcher);
    expect(calls).toEqual(["/"]);
  });

  test("an unreadable page is reported like the existing probe reports it", async () => {
    const { fetcher } = siteFetcher({});
    expect((await run(declare("plausible"), fetcher)).join(" ")).toContain(`probe could not read https://${HOST}/`);
    expect((await run(declare("lifeos-analytics"), fetcher)).join(" ")).toContain(`probe could not read https://${HOST}/`);
  });

  test("the no-analytics PROJECTS.md cell skips page entries", async () => {
    const projects = `| **site** | \`~/Projects/site\` | ${HOST} no-analytics |\n`;
    expect(await run(declare("plausible"), NO_FETCH, projects)).toEqual([]);
  });

  test("an unknown entry is one gap beside the real checks", async () => {
    const { fetcher } = siteFetcher({ "/": page("https://plausible.io/js/script.js") });
    const gaps = await run(declare("plausible", "matomo"), fetcher);
    expect(gaps.length).toBe(1);
    expect(gaps[0]).toContain("unknown check: matomo");
  });
});

describe("analyticsChecks: workers-logs", () => {
  const HOST = "shop.google.com";
  /** A temp project directory holding one wrangler config file. */
  function withProject<T>(file: string, content: string | null, fn: (dir: string) => T): T {
    const dir = mkdtempSync(join(tmpdir(), "drg-wrangler-"));
    try {
      if (content !== null) writeFileSync(join(dir, file), content);
      return fn(dir);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  const LOGS_ON = `{ "name": "demo-worker", "observability": { "enabled": true } }`;
  const LOGS_OFF = `{ "name": "demo-worker", "observability": { "enabled": false } }`;
  const deployIn = (dir: string, worker = "demo-worker"): DeployOrigin => ({ command: "bunx wrangler deploy", cwd: dir, worker });
  const logsGaps = (o: DeployOrigin | undefined, ...list: unknown[]) => analyticsChecksGaps(HOST, o, PROJECTS, declare(...list), NO_FETCH);

  test("not declared: a config with logs off is no gap", async () => {
    await withProject("wrangler.jsonc", LOGS_OFF, async (dir) => {
      expect(await analyticsChecksGaps(HOST, deployIn(dir), PROJECTS, parseAnalyticsChecks(null), NO_FETCH)).toEqual([]);
      expect(await logsGaps(deployIn(dir))).toEqual([]);
    });
  });

  test("declared, logs on: no gap", async () => {
    await withProject("wrangler.jsonc", LOGS_ON, async (dir) => {
      expect(await logsGaps(deployIn(dir), "workers-logs")).toEqual([]);
    });
  });

  test("declared, logs off: one gap naming the worker, the file and the fix", async () => {
    await withProject("wrangler.jsonc", LOGS_OFF, async (dir) => {
      const gaps = await logsGaps(deployIn(dir), "workers-logs");
      expect(gaps.length).toBe(1);
      expect(gaps[0]).toContain(`worker "demo-worker"`);
      expect(gaps[0]).toContain(join(dir, "wrangler.jsonc"));
      expect(gaps[0]).toContain(`"observability": { "enabled": true }`);
    });
  });

  test("declared, no wrangler config found: skipped silently", async () => {
    await withProject("wrangler.jsonc", null, async (dir) => {
      expect(await logsGaps(deployIn(dir), "workers-logs")).toEqual([]);
    });
  });

  test("declared, a non-wrangler or untraceable deploy: skipped silently", async () => {
    await withProject("wrangler.jsonc", null, async (dir) => {
      expect(await logsGaps({ command: "./deploy.sh --env prod", cwd: dir }, "workers-logs")).toEqual([]);
    });
    expect(await logsGaps(undefined, "workers-logs")).toEqual([]);
  });

  test("logs.enabled alone counts as on", async () => {
    await withProject("wrangler.jsonc", `{ "name": "demo-worker", "observability": { "logs": { "enabled": true } } }`, async (dir) => {
      expect(await logsGaps(deployIn(dir), "workers-logs")).toEqual([]);
    });
  });

  test("JSONC with comments and trailing commas is read", async () => {
    const jsonc = `{
  // the worker
  "name": "demo-worker", /* block */
  "note": "// not a comment, and a trailing comma follows",
  "observability": {
    "enabled": true,
  },
}`;
    expect(stripJsonc(jsonc)).toContain(`"// not a comment`);
    expect(wranglerObservability(jsonc, false)).toEqual({ name: "demo-worker", logsOn: true });
    await withProject("wrangler.jsonc", jsonc.replace("true", "false"), async (dir) => {
      expect((await logsGaps(deployIn(dir), "workers-logs"))[0]).toContain("Workers Logs off");
    });
  });

  test("wrangler.json is read", async () => {
    await withProject("wrangler.json", LOGS_OFF, async (dir) => {
      expect((await logsGaps(deployIn(dir), "workers-logs"))[0]).toContain(join(dir, "wrangler.json"));
    });
  });

  test("TOML: [observability] on, [observability.logs] on, inline table on, absent or false off", async () => {
    expect(wranglerObservability(`name = "demo-worker"\n[observability]\nenabled = true\n`, true)).toEqual({ name: "demo-worker", logsOn: true });
    expect(wranglerObservability(`name = "demo-worker"\n[observability.logs]\nenabled = true\n`, true)?.logsOn).toBe(true);
    expect(wranglerObservability(`name = "demo-worker"\nobservability = { enabled = true }\n`, true)?.logsOn).toBe(true);
    expect(wranglerObservability(`name = "demo-worker"\n[observability]\nenabled = false\n[vars]\nenabled = true\n`, true)?.logsOn).toBe(false);
    expect(wranglerObservability(`name = "demo-worker"\n`, true)?.logsOn).toBe(false);
    await withProject("wrangler.toml", `name = "demo-worker"\n[observability]\nenabled = false\n`, async (dir) => {
      expect((await logsGaps(deployIn(dir), "workers-logs"))[0]).toContain(join(dir, "wrangler.toml"));
    });
    await withProject("wrangler.toml", `name = "demo-worker"\n[observability]\nenabled = true\n`, async (dir) => {
      expect(await logsGaps(deployIn(dir), "workers-logs")).toEqual([]);
    });
  });

  test("configRoots (object form): found by worker name, ignored without one, a different worker skipped", async () => {
    await withProject("wrangler.jsonc", null, async (elsewhere) => {
      const root = mkdtempSync(join(tmpdir(), "drg-roots-"));
      try {
        mkdirSync(join(root, "demo-worker"));
        writeFileSync(join(root, "demo-worker", "wrangler.jsonc"), LOGS_OFF);
        const entry = { name: "workers-logs", configRoots: [root] };
        const origin = (worker?: string): DeployOrigin => ({ command: "wrangler deploy", cwd: elsewhere, ...(worker ? { worker } : {}) });
        expect((await logsGaps(origin("demo-worker"), entry))[0]).toContain(join(root, "demo-worker", "wrangler.jsonc"));
        expect(await logsGaps(origin("demo-worker"), "workers-logs")).toEqual([]);
        expect(await logsGaps(origin(), entry)).toEqual([]);
        expect(await logsGaps(origin("other-worker"), entry)).toEqual([]);
        writeFileSync(join(root, "demo-worker", "wrangler.jsonc"), LOGS_ON);
        expect(await logsGaps(origin("demo-worker"), entry)).toEqual([]);
      } finally {
        rmSync(root, { recursive: true, force: true });
      }
    });
  });

  test("judged on its own: logs off is a gap even when the page passes, and a failing page does not hide logs on", async () => {
    await withProject("wrangler.jsonc", LOGS_OFF, async (dir) => {
      const { fetcher } = siteFetcher({ "/": page("https://plausible.io/js/script.js") });
      const gaps = await analyticsChecksGaps(HOST, deployIn(dir), PROJECTS, declare("plausible", "workers-logs"), fetcher);
      expect(gaps.length).toBe(1);
      expect(gaps[0]).toContain("Workers Logs off");
    });
    await withProject("wrangler.jsonc", LOGS_ON, async (dir) => {
      const { fetcher } = siteFetcher({ "/": page("/app.js") });
      const gaps = await analyticsChecksGaps(HOST, deployIn(dir), PROJECTS, declare("plausible", "workers-logs"), fetcher);
      expect(gaps.length).toBe(1);
      expect(gaps[0]).toContain("passes none of the declared page checks");
    });
  });

  test("search order: cd target, then --config parent, then cwd, then roots; ~/ expands", () => {
    const o = { command: "cd ./app && wrangler deploy --config conf/wrangler.toml", cwd: "/work", worker: "demo-worker" };
    expect(configSearchDirs(o, ["~/roots"], "/fake-root")).toEqual(["/work/app", "/work/conf", "/work", "/fake-root/roots/demo-worker"]);
    expect(configSearchDirs({ command: "wrangler deploy -c /abs/dir/wrangler.json", cwd: "/work" }, ["/r"], "/fake-root")).toEqual(["/abs/dir", "/work"]);
  });

  test("scanDeploys records the worker name, cwd and command of the deploy that printed a domain", () => {
    const lines = [
      { sessionId: "s1", type: "assistant", cwd: "/work/app", message: { content: [{ type: "tool_use", id: "t1", name: "Bash", input: { command: "bunx wrangler deploy" } }] } },
      { sessionId: "s1", type: "user", message: { content: [{ type: "tool_result", tool_use_id: "t1", content: "Uploaded demo-worker (1.2 sec)\nDeployed demo-worker triggers (0.5 sec)\n  shop.google.com (custom domain)\n" }] } },
    ].map((l) => JSON.stringify(l)).join("\n");
    const scan = scanDeploys(lines, "s1");
    expect(scan.custom).toEqual(["shop.google.com"]);
    expect(scan.deployOf["shop.google.com"]).toEqual({ command: "bunx wrangler deploy", cwd: "/work/app", worker: "demo-worker" });
  });
});

describe("inventory leg", () => {
  test("the shipped template (empty TARGETS) is not required", () => {
    expect(readInventory(TEMPLATE)).toBeNull();
  });

  test("a real file holding the template is not required", () => {
    withFile("infra-inventory.ts", readFileSync(TEMPLATE, "utf-8"), (path) => {
      expect(readInventory(path)).toBeNull();
    });
  });

  test("empty TARGETS with a host named only in a comment is not required", () => {
    withFile("infra-inventory.ts", `// domain: "shop.google.com"\nexport const TARGETS: Target[] = [\n];\n`, (path) => {
      expect(readInventory(path)).toBeNull();
    });
  });

  test("fresh install: a custom domain with a PROJECTS.md row has no inventory gap", () => {
    expect(registrationGaps("shop.google.com", PROJECTS, readInventory(TEMPLATE), null)).toEqual([]);
  });

  test("a populated inventory is still required, and a missing host is a gap", () => {
    withFile("infra-inventory.ts", `export const TARGETS = [{ name: "site", type: "site", domain: "other.google.com", paths: ["/"] }];\n`, (path) => {
      const inventory = readInventory(path);
      expect(inventory).not.toBeNull();
      expect(registrationGaps("shop.google.com", PROJECTS, inventory, null).join(" ")).toContain("infra-inventory.ts curated target");
      expect(registrationGaps("other.google.com", "- other.google.com\n", inventory, null)).toEqual([]);
    });
  });

  test("non-empty TARGETS with no matchable host (template literal) stays a gap", () => {
    withFile("infra-inventory.ts", "const sub = \"shop\";\nexport const TARGETS = [{ name: \"site\", domain: `${sub}.google.com` }];\n", (path) => {
      const inventory = readInventory(path);
      expect(inventory).not.toBeNull();
      expect(registrationGaps("shop.google.com", PROJECTS, inventory, null).join(" ")).toContain("infra-inventory.ts");
    });
  });

  test("empty TARGETS filled by a later push stays required", () => {
    withFile("infra-inventory.ts", "export const TARGETS: Target[] = [];\nTARGETS.push({ name: \"site\", domain: `${\"shop\"}.google.com` });\n", (path) => {
      expect(readInventory(path)).not.toBeNull();
    });
  });

  test("a truncated inventory stays a gap", () => {
    withFile("infra-inventory.ts", `export const TARGETS: Target[] = [`, (path) => {
      expect(readInventory(path)).not.toBeNull();
    });
  });

  test("an empty file stays a gap", () => {
    withFile("infra-inventory.ts", "", (path) => {
      const inventory = readInventory(path);
      expect(inventory).not.toBeNull();
      expect(registrationGaps("shop.google.com", PROJECTS, inventory, null).join(" ")).toContain("infra-inventory.ts");
    });
  });

  test.skipIf(!CAN_CHMOD)("an inventory that exists but cannot be read (mode 000) stays required", () => {
    withFile("infra-inventory.ts", readFileSync(TEMPLATE, "utf-8"), (path) => {
      chmodSync(path, 0o000);
      try {
        expect(readInventory(path)).toBe("");
      } finally {
        chmodSync(path, 0o600);
      }
    });
  });

  test("an absent inventory is not required", () => {
    expect(readInventory(join(tmpdir(), "drg-no-such-inventory.ts"))).toBeNull();
  });

  test("workers.dev leg: null inventory is no inventory gap, an unreadable one is", () => {
    const host = "worker.acct.workers.dev";
    const projects = `- ${host}\n`;
    expect(workersDevGaps(host, projects, null, null, [])).toEqual([]);
    expect(workersDevGaps(host, projects, "", null, []).join(" ")).toContain("infra-inventory.ts");
  });
});
