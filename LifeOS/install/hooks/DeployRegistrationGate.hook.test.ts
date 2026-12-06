import { describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import {
  analyticsLegGaps,
  analyticsRegistryConfigured,
  loadAnalyticsLeg,
  readInventory,
  registrationGaps,
  workersDevGaps,
  type AnalyticsLeg,
} from "./DeployRegistrationGate.hook";

const TEMPLATE = join(import.meta.dir, "..", "USER", "CUSTOMIZATIONS", "WORKFLOWS", "Shared", "infra-inventory.ts");
const SHIPPED_CONFIG = join(import.meta.dir, "..", "USER", "CONFIG", "deploy-registration-gate.json");

const PROJECTS = "- **site** — live at shop.google.com\n";
const NO_REGISTRY: AnalyticsLeg = { configured: false, registryFiles: null, registryUnavailable: null };
const REGISTRY: AnalyticsLeg = { configured: true, registryFiles: null, registryUnavailable: null };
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

/** A fetcher that serves one page and records every request. */
function pageFetcher(html: string): { fetcher: typeof fetch; calls: string[] } {
  const calls: string[] = [];
  const fetcher = (async (input: string | URL | Request) => {
    calls.push(String(input));
    return new Response(html, { status: 200 });
  }) as typeof fetch;
  return { fetcher, calls };
}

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

describe("analytics leg gaps", () => {
  test("not configured: a page with no tracker is no gap and is never fetched", async () => {
    const { fetcher, calls } = pageFetcher("<html><head></head></html>");
    expect(await analyticsLegGaps("shop.google.com", PROJECTS, NO_REGISTRY, fetcher)).toEqual([]);
    expect(calls).toEqual([]);
  });

  test("configured: a page with no tracker is a gap", async () => {
    const { fetcher, calls } = pageFetcher("<html><head></head></html>");
    const gaps = await analyticsLegGaps("shop.google.com", PROJECTS, REGISTRY, fetcher);
    expect(gaps.length).toBe(1);
    expect(gaps[0]).toContain("analytics tracker script not found");
    expect(calls.length).toBe(1);
  });

  test("configured: an unreachable page is a gap", async () => {
    const fetcher = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
    const gaps = await analyticsLegGaps("shop.google.com", PROJECTS, REGISTRY, fetcher);
    expect(gaps.join(" ")).toContain("probe could not read https://shop.google.com/");
  });

  test("configured: the no-analytics PROJECTS.md cell still skips the leg", async () => {
    const projects = "| **site** | `~/Projects/site` | shop.google.com no-analytics |\n";
    const { fetcher, calls } = pageFetcher("<html></html>");
    expect(await analyticsLegGaps("shop.google.com", projects, REGISTRY, fetcher)).toEqual([]);
    expect(calls).toEqual([]);
  });

  test("configured: a registry that cannot be checked is a gap", async () => {
    const leg: AnalyticsLeg = { configured: true, registryFiles: null, registryUnavailable: "the registry repo is missing" };
    const { fetcher } = pageFetcher(`<script src="/assets/analytics.js"></script>`);
    const gaps = await analyticsLegGaps("shop.google.com", PROJECTS, leg, fetcher);
    expect(gaps.join(" ")).toContain("Analytics registries could not be checked: the registry repo is missing");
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
