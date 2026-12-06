/**
 * The shipped USER/SECURITY/AUDIT/finders.json template: it passes the manifest checks, names a finder
 * for every Achilles source a scan can feed, and lets `SecurityAudit.ts run --dry-run` plan on a fresh
 * install instead of failing on a missing file.
 */
import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { SOURCES } from "./Achilles";
import { loadManifest } from "./SecurityAudit";

const TEMPLATE = join(import.meta.dir, "..", "..", "USER", "SECURITY", "AUDIT", "finders.json");

describe("finders.json template", () => {
  test("passes loadManifest and covers every Achilles source but manual", () => {
    const m = loadManifest(TEMPLATE);
    expect(m.finders.map((f) => f.source).sort()).toEqual(SOURCES.filter((s) => s !== "manual").sort());
  });

  test("runs nothing inside the audit as shipped, and every finder says why", () => {
    for (const f of loadManifest(TEMPLATE).finders) {
      expect(f.mode).not.toBe("run");
      expect(f.reason?.trim().length).toBeGreaterThan(20);
    }
  });

  test("run --dry-run plans every finder from the template", () => {
    const p = Bun.spawnSync([process.execPath, join(import.meta.dir, "SecurityAudit.ts"), "run", "--dry-run", "--json"], {
      stdout: "pipe", stderr: "pipe",
      env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", SECURITY_AUDIT_MANIFEST: TEMPLATE },
    });
    expect(p.exitCode).toBe(0);
    const out = JSON.parse(p.stdout.toString());
    expect(out.ok).toBe(true);
    expect(out.planned).toHaveLength(SOURCES.length - 1);
    expect(out.run_now).toEqual([]);
  });
});
