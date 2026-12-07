---
provenance: template
---

# SCANNERS — your nightly security scan

`scanners.json` here turns on the local nightly scan. It ships with no targets, so nothing is scanned until you list something you own.

## What lives here

- `scanners.json` — your targets (URLs and repo folders) and the scanners you enable. You edit this.
- `adapters/` — optional. One `.ts` file per scanner you add yourself; see `LIFEOS/TOOLS/scanners/types.ts` for the contract and `LIFEOS/TOOLS/scanners/baseline.ts` for an example. A shipped scanner wins a name clash.
- `last-run.json` — written by each run; `bun LIFEOS/TOOLS/ScanRun.ts status` reads it.

The findings go to `LIFEOS/USER/SECURITY/ACHILLES/scanner-findings.jsonl`, which Achilles reads. Setup end to end: `LIFEOS/DOCUMENTATION/Achilles/AchillesSystem.md`, Local nightly scanner.

## Privacy

Nothing in this directory ships in a public LifeOS release except this scaffold. Your targets and findings stay on your machine.
