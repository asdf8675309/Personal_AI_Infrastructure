/**
 * The adapter contract for ScanRun.ts. One adapter is one TypeScript file in this folder (or in the user's
 * adapters folder) with a default export of a ScannerAdapter. The runner owns targets, the ledger and the
 * safety filter; an adapter only turns one tool's output into RawFinding records.
 */

export type TargetKind = "url" | "repo";

/** One thing the user listed in scanners.json. `value` is the string exactly as configured; `path` is a repo's expanded directory. */
export interface Target { kind: TargetKind; value: string; path?: string }

/** One weakness an adapter saw. `target` must be the `value` of a target handed to the adapter. */
export interface RawFinding {
  target: string;
  category: string;
  /** A stable id for the weakness. The runner prefixes it with `<adapter name>/`, which is how a finding is tied to its scanner. */
  check: string;
  /** critical, high, medium or low (any case). Anything else is dropped by the runner. */
  severity: string;
  evidence: string;
}

export interface ExecResult { code: number; stdout: string; stderr: string; timedOut: boolean }
export type ExecFn = (argv: string[], opts?: { timeoutMs?: number; cwd?: string }) => Promise<ExecResult>;

export interface ScanContext {
  /** Only the targets of the kinds this adapter declared. */
  targets: Target[];
  /** The adapter's own entry in scanners.json, minus nothing: `enabled` is included. */
  options: Record<string, unknown>;
  now: () => Date;
  /** Runs a program with an argv array (no shell). Tests replace it with recorded output. */
  exec: ExecFn;
  /** Absolute path of a program on PATH, or null. */
  which: (bin: string) => string | null;
}

export interface ScanResult {
  /** `ran`: the scan completed. `unavailable`: the tool is not installed. `skipped`: the adapter chose not to run, with a reason. A thrown error is `failed`. */
  status: "ran" | "unavailable" | "skipped";
  reason?: string;
  findings: RawFinding[];
  /** The target values this run covered completely. A finding on a covered target that is gone resolves; on any other target it is left alone. */
  covered: string[];
  /** Short facts for the status line, such as "2 findings dropped: file not in the source". */
  notes?: string[];
}

export interface ScannerAdapter {
  /** Lowercase letters, digits and hyphens. The name in scanners.json and the prefix of every check this adapter writes. */
  name: string;
  description: string;
  kinds: TargetKind[];
  run(ctx: ScanContext): Promise<ScanResult>;
}

/** A program run with a deadline and no shell. A missing program throws; a nonzero exit does not. */
export const defaultExec: ExecFn = async (argv, opts = {}) => {
  const proc = Bun.spawn(argv, { stdout: "pipe", stderr: "pipe", stdin: "ignore", ...(opts.cwd ? { cwd: opts.cwd } : {}) });
  let timedOut = false;
  const timer = opts.timeoutMs ? setTimeout(() => { timedOut = true; proc.kill(); }, opts.timeoutMs) : null;
  try {
    const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
    return { code, stdout, stderr, timedOut };
  } finally {
    if (timer) clearTimeout(timer);
  }
};

export const defaultWhich = (bin: string): string | null => Bun.which(bin);
