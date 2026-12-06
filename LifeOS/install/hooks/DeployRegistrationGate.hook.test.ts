import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import {
  analyticsLegGaps,
  analyticsRegistryConfigured,
  inventoryNamesHost,
  readInventory,
  registrationGaps,
  type AnalyticsLeg,
} from "./DeployRegistrationGate.hook";

const TEMPLATE = join(import.meta.dir, "..", "USER", "CUSTOMIZATIONS", "WORKFLOWS", "Shared", "infra-inventory.ts");
const SHIPPED_CONFIG = join(import.meta.dir, "..", "USER", "CONFIG", "deploy-registration-gate.json");

const PROJECTS = "- **site** — live at shop.google.com\n";
const NO_REGISTRY: AnalyticsLeg = { configured: false, registryFiles: null, registryUnavailable: null };
const REGISTRY: AnalyticsLeg = { configured: true, registryFiles: null, registryUnavailable: null };

/** A fetcher that serves one page and records every request. */
function pageFetcher(html: string): { fetcher: typeof fetch; calls: string[] } {
  const calls: string[] = [];
  const fetcher = (async (input: string | URL | Request) => {
    calls.push(String(input));
    return new Response(html, { status: 200 });
  }) as typeof fetch;
  return { fetcher, calls };
}

describe("analytics leg", () => {
  test("shipped gate config reads as not configured", () => {
    expect(analyticsRegistryConfigured(readFileSync(SHIPPED_CONFIG, "utf-8"))).toBe(false);
    expect(analyticsRegistryConfigured(null)).toBe(false);
  });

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
  test("the shipped template names no host", () => {
    expect(readInventory(TEMPLATE)).toBeNull();
  });

  test("fresh install: a custom domain with a PROJECTS.md row has no inventory gap", () => {
    expect(registrationGaps("shop.google.com", PROJECTS, readInventory(TEMPLATE), null)).toEqual([]);
  });

  test("a populated inventory is still required, and a missing host is a gap", () => {
    const dir = mkdtempSync(join(tmpdir(), "drg-inventory-"));
    try {
      const path = join(dir, "infra-inventory.ts");
      writeFileSync(path, `export const TARGETS = [{ name: "site", type: "site", domain: "other.google.com", paths: ["/"] }];\n`);
      const inventory = readInventory(path);
      expect(inventory).not.toBeNull();
      expect(registrationGaps("shop.google.com", PROJECTS, inventory, null).join(" ")).toContain("infra-inventory.ts curated target");
      expect(registrationGaps("other.google.com", "- other.google.com\n", inventory, null)).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("a host named only in a comment does not make the inventory configured", () => {
    expect(inventoryNamesHost(`// domain: "shop.google.com"\nexport const TARGETS = [];\n`)).toBe(false);
    expect(inventoryNamesHost(`export const TARGETS = [{ domain: "shop.google.com" }];\n`)).toBe(true);
  });

  test("an inventory that exists but cannot be read stays required", () => {
    const dir = mkdtempSync(join(tmpdir(), "drg-inventory-"));
    try {
      expect(readInventory(dir)).toBe("");
      expect(registrationGaps("shop.google.com", PROJECTS, readInventory(dir), null).join(" ")).toContain("infra-inventory.ts");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("an absent inventory is not required", () => {
    expect(readInventory(join(tmpdir(), "drg-no-such-inventory.ts"))).toBeNull();
  });
});
