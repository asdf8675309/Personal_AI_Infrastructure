---
version: 1.5.0
---

# Achilles — the vulnerability management system

> The system that knows where the heels are. One registry of record for every
> known weakness across the estate — any category, any finder — with a
> lifecycle from found to closed-with-evidence. Standing risks live in the
> ThreatModel risk register; Achilles holds the concrete instances.
> ISA (state of record): `LIFEOS/ACHILLES/ISA.md` (maintainer-side; the ISA does not ship).

## The loop

Progressive verification stays with each finder and its owning ISA. Frequent critical checks are deterministic, token-free asserts; deeper semantic investigation runs on explicit build or scheduled integrity lanes, after prerequisites. Achilles consumes findings and evidence through existing integrations, never reruns judges during synchronization, and never treats a tournament winner or unavailable verifier as remediation evidence. Uptime remains Bunker's plane. The shared contract is `skills/Assay/References/Progressive.md`.

```
finders                    registry                     surfaces
───────                    ────────                     ────────
Synapse story match   ┐                            ┌→ Pulse /achilles page
Pentest verified PoC   ┤                            ├→ Pulse red banner — the ONE security strip
Workflows infra scan  ├→  Achilles.ts add  →  ────┤→ work-repo ticket (label: security)
Socrates persisting   ┤   registry.json           ├→ email (new security work)
ThreatModel review    ┤                            └→ daily remediation ping (09:00)
a private vulnerability-management skill, if installed  ┤
manual                ┘
                       close ←── evidence required; closes the work-repo ticket in the same motion
```

Achilles is the only place vulnerabilities are managed or reported. Pulse has
exactly one security strip and it reads the registry; no finder wears its own
banner (the scanner did until 2026-09-07 — ISA Decisions).

## Components

| Piece | Path | Job |
|---|---|---|
| Registry | `LIFEOS/USER/SECURITY/ACHILLES/registry.json` | typed entries, git-audited, private |
| CLI | `LIFEOS/TOOLS/Achilles.ts` | add · list · show · update · close · reopen · ticket · sync-scanner · stats · open-crit · gen-stack · classify · apply · backfill-risk · relabel · expire-acceptances · unmapped — every mutation passes invariants; `ticket` opens the work-repo issue and `close` closes it (Achilles owns both ends) |
| Scanner leg | `LIFEOS/TOOLS/AchillesSync.ts` + workflow `achilles-sync` | hourly at :20 (after the scanner's :00 run), headless: mirrors the scanner's findings ledger — persisted findings (3+ consecutive fails, never `availability`) register as `workflows-scanner` entries (entries stored under the scanner's old source name resolve to it through an alias), resolved ones close with the reason mapped, retired-then-back ones reopen; critical/high get a ticket. Read-only toward the scanner. Same run, browser-patch leg (2026-09-15): an open Synapse entry affecting Google Chrome closes as remediated when the installed build (Info.plist) is at or above the highest build number on the story it links — a browser that auto-updates can sit for days already patched |
| Local scanner | `LIFEOS/TOOLS/ScanRun.ts` + adapters in `LIFEOS/TOOLS/scanners/` + workflow `security-scan` + config `LIFEOS/USER/SECURITY/SCANNERS/scanners.json` | nightly, on your own machine: runs the scanners you enable (`baseline`, `nuclei`, `metis`, `supplychain`) against the targets you list and writes the scanner ledger the scanner leg reads. Setup: § Local nightly scanner |
| Stack manifest | `LIFEOS/USER/SECURITY/ACHILLES/stack.json` | owned-tech terms generated from the Atlas snapshot + GEAR.md (`gen-stack`) |
| Pulse module | `LIFEOS/PULSE/modules/achilles.ts` | GET `/api/achilles` (registry stats and entries, plus the newest security audit's coverage and exposure line), `/api/achilles/banner`, `/api/achilles/report` (the newest security audit report); read-only |
| Pulse page | `Observability/src/app/achilles/page.tsx` | the board: open by severity, history, categories |
| Banner | `Observability/src/components/AchillesBanner.tsx` | red strip on every Pulse page while any critical/high entry is open; clears only by closing the entry |
| Synapse leg | a maintainer-side Workflows worker | called by the amber router on every `security_critical` capture (NOT in the public release payload — the Workflows worker tree is maintainer-side) |
| Remediation ping | `LIFEOS/TOOLS/AchillesPing.ts` + workflow `achilles-ping` | daily 09:00, headless: one email by fix class — patches ready to land, items that need the principal, the nightly queue, what closed itself; silent when nothing is open and nothing auto-closed |
| Fix class | `fix_class` on every entry, stamped at `add` by `classifyFix` (source + shape) plus `USER/SECURITY/ACHILLES/fix-classes.json` overrides; `achilles classify --apply` backfills | **auto** — the system closes it on evidence (a patched browser, a retired job) · **agent** — a worker can prepare a verified patch · **human** — a decision, credential, live infra, or dashboard. work-repo tickets carry `fix:<class>`; `stats` reports open by class and time-to-close (target: under a day for auto and agent) |
| Remediation loop | `LIFEOS/TOOLS/AchillesRemediate.ts` + workflows `achilles-remediate` (nightly 02:30, full pass) and `achilles-urgent` (hourly, critical/high first seen in the last 24h) | picks open entries severity first, then oldest; resolves the repo from a served domain or a project name in `affected` (PROJECTS.md), never guessing; skips duplicates of an older open entry; dispatches a codex worker (Sol, low effort) into a throwaway clone and keeps only a tested diff. A LifeOS-install patch lands on main through `applyPatch` in unattended mode (gate paths, a foreign index, or a blocked or unavailable `Review.ts` refuse it); a project patch is never applied, only offered as a "y" ask. Blocked, needs-repo and false-positive attempts escalate on that pass, two unresolved attempts escalate, and a human-class critical/high escalates with no worker run. Escalations and asks go to the principal as one frozen text per pass (Problem / Pick / Reply: y ACH-NNNN, under 400 chars) via an ordinary high Vigil event, credited as delivered only by a real send of its story key; Vigil re-checks it at send time and holds it if it went stale. Single-flight lock; one Vigil run line per run. Never deploys, pushes, or touches credentials. ISA F7–F9 |
| Apply | `achilles apply <id>` | lands a ready patch on main: `git apply --check`, refuses files with uncommitted work, applies, runs the repo's tests (reverts on red), commits with the worker's co-author trailer. The repo's gated deploy is the principal's next word |
| Security audit | `LIFEOS/TOOLS/SecurityAudit.ts` + workflow `security-audit` (Sundays 06:17) + manifest `LIFEOS/USER/SECURITY/AUDIT/finders.json` | The one front door for a full audit: `run [--dry-run] [--json]`, `start`, `finder <id>`, `report`. The manifest names one finder per Achilles source, each with a mode (`run`, `continuous`, `manual` or `unbuilt`); every mode but `run` is reported as skipped with its reason, so coverage is never overstated. One private report under `USER/SECURITY/AUDITS/` opens on an exposure line, then open findings per estate and life risk, the finders, unanswerable security questions, overdue risk reviews and the change since the last run. It reads the registry, the estate register and TELOS and never writes them; its Vigil events carry counts and ids only. Pulse reads it through `/api/achilles/report` |

## Entry lifecycle

`open` → (`in_progress`) → `remediated | accepted | false_positive` — closing
requires `--evidence` and closes the linked work-repo issue in the same motion.
The closing comment carries the evidence, so it goes only to a repo the
work-config loader has verified private (the same gate as `ticket`). An
unverified or public repo is refused: the local close still stands, and the
JSON result carries `work_issue_close_refused` with the reason.
`informational` is the terminal status for security stories that did NOT match
owned tech: visible on the board, never bannered, never ticketed.

Categories: `technical | financial | reputational | legal | physical |
operational`. Severities: `critical | high | medium | low`. An entry may carry
`risk_ref: R-xxx` linking it to the ThreatModel risk register (validated
against the register at write time). That register row in turn carries
`telos_ref: Rn` — the life-level risk in the principal's TELOS `## Risks (RN)`
section (`LIFEOS/TOOLS/TelosRisks.ts`) — so an entry reads up the chain
ACH → R-xxx → Rn: which of the ten things that could take the principal off
their path this finding is an instance of, and what its prevent/detect/respond
state was when the finding opened. Achilles never points at `Rn` directly; the
estate register is the join.

## The Synapse leg (story → finding)

The amber router's classifier flags `security_critical` (prefilter). The leg
then judges the story against the GENERATED stack manifest with one Inference
call — same vendor AND same product line, never keyword grep — and:

- **matched** → registry entry (open) + work-repo issue (label `security`,
  hidden marker `<!-- achilles:amber:<capture-id> -->` for dedupe) + email.
  Fires on scheduled runs too (does not wait for `--commit-issues`; principal
  directive 2026-08-26). `--dry-run` suppresses everything.
- **unmatched** → registry entry (`informational`). No noise.

Idempotent per capture via `source_ref: amber:<id>`.

## Finder contracts

- **Pentest** (maintainer-side; not in the public release payload): after the PoC gate verifies a finding, register it:
  `bun ~/.claude/LIFEOS/TOOLS/Achilles.ts add --title "<finding>" --category technical --severity <cvss-band> --source pentest --source-ref "pentest:<engagement>:<finding-slug>" --affected "<target>" --evidence "<poc-ref>"`.
  External-target findings (bounty programs) stay in their engagement reports;
  Achilles registers findings against OUR estate.
- **ThreatModel**: a review that surfaces a concrete, actionable weakness
  registers it with `--source threatmodel --risk-ref R-xxx`; the register keeps
  the standing risk, Achilles tracks the instance to closure.
- **Socrates**: the standing-question router registers a finding that has
  persisted past its cadence threshold (`--source socrates --source-ref
  "socrates:<question>|<instance>#<finding>"`), tickets it, and closes the
  entry itself when the question passes again — `LIFEOS/SOCRATES/Router.ts`.
- **Workflows infra scanner**: findings persist to its findings log first
  (first-seen/cleared/alerted); `AchillesSync.ts` mirrors that log hourly
  (`source_ref: workflows:<target|category|check>#<first_seen>`; refs stored with the old prefix resolve to the same entry), so a scanner
  finding IS an Achilles entry once it has persisted. Resolution mapping: pass →
  remediated · tombstoned → accepted (note carried) · not-applicable / retired →
  false_positive. To accept a finding by design, tombstone it in the scanner
  (`POST /findings/resolve {key, note}`); the sync closes the entry as accepted
  on its next pass. The scanner never reads Achilles.
- **Socrates view-questions never register.** A question answered BY the
  scanner or BY Achilles carries `route: "none"`
  in the question pack: it still ticks and shows on the Socrates board, but a
  persisting failure is held, not registered — the concrete findings already
  are entries, and a question answered by Achilles would otherwise feed on its
  own output.
- **Bunker code-sweep**: `bunker code-sweep <app>` (the white-box leg of Bunker's security plane) registers each
  finding it corroborates against the source with `--source codesweep` and a `codesweep:<app>:<hash>` source ref;
  the proposed patch and WAF rule stay held in Bunker's data dir.
- **A private vulnerability-management skill, if installed**: a stack-relevant CVE from its research runs registers
  with `--source vulnmanagement --cve CVE-...`.
> The Bunker CLI is maintainer-private and not in the public release; run code rows with `bun test ./<path>` and suite rows with `bun skills/Assay/Tools/EvalRunner.ts`.

## Bring your own scanner

The infra-security scanner Worker is maintainer-side and does not ship. An
install can feed its own scanner's results instead, through a local ledger:

- **Path:** `LIFEOS/USER/SECURITY/ACHILLES/scanner-findings.jsonl` (private USER
  tree). `ACHILLES_SCANNER_LEDGER_PATH` overrides it.
- **Precedence:** a Worker configured in `~/.config/workflows/config.yaml` wins
  and the file is not read. With no Worker, the file is read when it exists.
  With neither, `sync-scanner` says "no scanner configured" and SOC-0001 and
  SOC-0002 stay `unknown`. Each reader decides "configured" with its own existing
  check: `AchillesSync.ts` (`scannerConfig()`) also validates the hostname labels
  and origin, while the Socrates adapter (`fleetConfig()`) needs only `subdomain`
  and `auth_token`. A config that has both keys but fails that validation sends
  `sync-scanner` to the ledger while Socrates still calls the Worker.
- **Readers:** `AchillesSync.ts` (`bun LIFEOS/TOOLS/Achilles.ts sync-scanner`) and
  the Socrates `workflows-scanner` adapter. Both apply the rules they apply to
  Worker findings: registration after `seen_count` reaches 3, no `availability`
  entries, the resolution mapping above, and the same `workflows:<key>#<first_seen>`
  source ref.
- **Format:** JSON Lines, one finding per line, the `ScannerFinding` interface in
  `LIFEOS/TOOLS/AchillesSync.ts`. Blank lines are ignored. Your scanner rewrites
  the whole file each run with every finding it tracks, resolved ones included.
  Each `key` + `first_seen` pair appears once. Write it atomically: write a temp
  file in the same directory, then rename it over `scanner-findings.jsonl`, so a
  reader never sees a torn last line.

| Field | Type | Meaning |
|---|---|---|
| `key` | string | `<target>\|<category>\|<check>`, exactly |
| `target` | string | what was probed, such as `app.google.com` |
| `category` | string | the check family; `client-secrets` and `sensitive-files` answer SOC-0002, `availability` never registers |
| `check` | string | the check name |
| `severity` | string | `critical`, `high`, `medium` or `low`; any other value is skipped and reported |
| `evidence` | string | what the probe saw |
| `first_seen`, `last_seen` | ISO 8601 date-time with a zone | first and latest failing run, such as `2026-12-01T00:00:00Z` |
| `seen_count` | integer | consecutive failing runs |
| `resolved_at` | ISO 8601 date-time with a zone, or `null` | when it stopped failing; `null` while open (required) |
| `resolved_reason` | optional | `pass`, `tombstoned`, `not-applicable` or `retired`; absent means `pass` |
| `resolved_note` | optional string | carried into the entry when `tombstoned` |

```json
{"key":"app.google.com|tls|cert-expiry","target":"app.google.com","category":"tls","check":"cert-expiry","severity":"high","evidence":"certificate expires in 5 days","first_seen":"2026-12-01T00:00:00Z","last_seen":"2026-12-01T03:00:00Z","seen_count":4,"resolved_at":null}
```

A malformed ledger is an error, never skipped: `sync-scanner` exits 1 and the
Socrates answer is `unknown`, both naming the file and line. To count the scanner
in the security audit's coverage, set the `workflows-scanner` finder in
`USER/SECURITY/AUDIT/finders.json` to `"mode": "run"` with
`"run": ["bun", "LIFEOS/TOOLS/Achilles.ts", "sync-scanner"]`. With neither a Worker
nor a ledger, that finder exits 0 with "nothing to sync" and still counts as ran. The `achilles-sync`
and `security-audit` workflow definitions are maintainer-side: on a public
install, schedule `sync-scanner` and `bun LIFEOS/TOOLS/SecurityAudit.ts run`
yourself (the `security-scan` workflow below already schedules `sync-scanner` after
each nightly scan).

## Local nightly scanner

`LIFEOS/TOOLS/ScanRun.ts` is a scanner you can run on your own machine. It is the
writer of the ledger above: you list the sites and repos you own, it runs the
scanners you enable each night, and it keeps `scanner-findings.jsonl` current.
No Worker, VM or vendor account is needed. A configured Worker still wins over
the ledger (Precedence, above), so use one or the other.

Four scanners ship. Each is one file in `LIFEOS/TOOLS/scanners/`.

| Scanner | Handles | Needs | What it checks |
|---|---|---|---|
| `baseline` | URL targets | nothing | TLS certificate expiry, security headers (HSTS, CSP, `nosniff`, clickjacking), HTTP-to-HTTPS redirect, and an exposed `/.git/HEAD`, `/.env` or `/server-status` (confirmed by content, so a single-page app that answers 200 to every path is not a hit) |
| `nuclei` | URL targets | the `nuclei` binary and its templates | nuclei templates with `intrusive`, `dos`, `fuzz` and `brute` excluded and a rate limit of 10 requests a second; no update check and no interaction server |
| `metis` | repo targets | Metis, set up with the model provider you want it to use | AI-assisted code review. Each finding must match the source (file inside the repo, line exists, quoted code present) or it is dropped |
| `supplychain` | repo targets | nothing | known-malicious npm releases in `bun.lock` and `package-lock.json`, through `PackageScan.ts` and OSV |

### Set it up

1. **List your targets.** Edit `LIFEOS/USER/SECURITY/SCANNERS/scanners.json`. It
   ships with no targets, and a run with none does nothing and says so.

   ```json
   {
     "targets": [
       { "kind": "url", "value": "https://www.google.com" },
       { "kind": "repo", "value": "~/Projects/my-app" }
     ],
     "scanners": {
       "baseline": { "enabled": true },
       "nuclei": { "enabled": true, "rate_limit": 10 },
       "supplychain": { "enabled": true },
       "metis": { "enabled": false }
     }
   }
   ```

   `kind` is `url` (an http or https URL, no credentials) or `repo` (a directory).
   Only list what you own. A scanner enabled in the file but absent from the
   machine reports `unavailable` and never counts as a clean scan.
2. **Install what you want beyond `baseline`.** For nuclei: `brew install nuclei`
   (or the releases page at github.com/projectdiscovery/nuclei), then
   `nuclei -update-templates` once. For Metis: install it and set up its model
   provider, then give the runner the command that reviews one repo and writes a
   report. Metis's command line changes between releases, so the argv is yours,
   with `{repo}` and `{out}` filled in (the report is read from `{out}` if the
   command wrote one, else from its stdout; SARIF and Metis's JSON review list
   are both read):

   ```json
   "metis": { "enabled": true, "command": ["metis", "<your review flags>", "{repo}", "--output-file", "{out}"], "timeout_minutes": 60 }
   ```

   Metis sends code to whichever model provider you configured for it, which is
   a cost and a data decision. Measure a run on one repo before you schedule it nightly.
3. **Try it once.** `bun LIFEOS/TOOLS/ScanRun.ts run`, then
   `bun LIFEOS/TOOLS/ScanRun.ts status`. Status says what each enabled scanner
   did (`ran`, `skipped`, `unavailable` or `failed`), the reason, and warns when
   the last run is older than 36 hours.
4. **Schedule it.** The `security-scan` workflow ships in
   `LIFEOS/USER/WORKFLOWS/security-scan.workflow.yaml`: 03:00 in the principal's
   time zone each night, then `Achilles.ts sync-scanner` so the morning findings
   are in Achilles. Install the schedule once with
   `bun LIFEOS/WORKFLOWS/engine/schedule-install.ts install security-scan`, and
   check it with `bun LIFEOS/WORKFLOWS/workflow.ts next security-scan`. It runs
   through the Workflows dispatcher; it adds no launchd job of its own.
5. **Count it in the audit (optional).** Set the `workflows-scanner` finder in
   `USER/SECURITY/AUDIT/finders.json` to `"mode": "run"` as described above.
6. **Read it in the morning.** Persisted findings appear on the Pulse `/achilles`
   page, critical and high ones raise the banner and the ticket path, and
   Socrates SOC-0001 and SOC-0002 read the same ledger.

### How the ledger is kept

- **Tied to a scanner by name.** Every `check` starts with the scanner's name and
  a slash (`baseline/hsts-missing`, `nuclei/git-config`). The runner adds the
  prefix, so an adapter returns bare ids.
- **Seen again** keeps `first_seen`, sets `last_seen` and adds one to `seen_count`.
  A second run within 6 hours of the last sighting is the same night and adds
  nothing, so a manual run does not speed up the persistence rule.
- **Gone** on a night its scanner ran and covered that target sets `resolved_at`
  and `resolved_reason: "pass"`. A finding whose scanner did not run (missing,
  disabled, failed, or it could not reach that target) is left exactly as it was.
  A finding that comes back after resolving is a new record with a new `first_seen`.
- **Persistence.** Achilles registers a finding once `seen_count` reaches
  `PERSIST_AFTER` in `AchillesSync.ts` (3). With one scan a night that is three
  nights before a weakness is filed.
- **Resolved records** stay 30 days so the sync can close their entries, then drop out.
- **No run, no ledger.** If no scanner ran, the ledger is neither created nor
  changed: an empty ledger would read as a clean scan. If a scanner ran and
  found nothing, the ledger is written empty.
- **Atomic.** The ledger is written to a temp file and renamed over the old one;
  a failed write leaves the previous ledger in place. A ledger that does not
  parse is never overwritten: the run stops and names the file and line.

### Safety

- **Only your targets.** Every adapter is handed only the targets you listed for
  the kinds it handles, and the runner drops any finding whose target is not on
  that list. `baseline` follows a redirect only to the same origin. nuclei
  records for a host or a match location that is not listed are dropped.
- **Only read-only checks.** Nothing writes to a target. `baseline` sends GET
  requests to the listed origin, to `/.git/HEAD`, `/.env` and `/server-status`
  on it, and to plain-HTTP port 80 of an https target on the default port. The
  content of an exposed `.env` is never recorded.
- **What leaves the machine.** `supplychain` sends package names and versions to
  api.osv.dev. `metis` sends code to your Metis model provider. Nothing else
  goes anywhere but your listed targets.

### Add your own scanner

One file and one config entry; the runner is not edited. Put the file in
`LIFEOS/USER/SECURITY/SCANNERS/adapters/` (yours, survives upgrades) and add the
scanner's name to `scanners` in `scanners.json`.

```ts
import type { ScannerAdapter } from "../../../../TOOLS/scanners/types";

const adapter: ScannerAdapter = {
  name: "robots-check",          // lowercase letters, digits, hyphens
  description: "Flags a site with no robots.txt",
  kinds: ["url"],                // "url", "repo" or both
  async run(ctx) {
    const findings = [];
    const covered = [];
    for (const t of ctx.targets) {
      const res = await fetch(new URL("/robots.txt", t.value));
      covered.push(t.value);     // scanned completely: findings gone from this target resolve
      if (res.status === 404) findings.push({ target: t.value, category: "config", check: "robots-missing", severity: "low", evidence: "GET /robots.txt returned 404" });
    }
    return { status: "ran", findings, covered };
  },
};
export default adapter;
```

`ctx.exec` runs a program without a shell and `ctx.which` finds one on PATH; use
them (rather than spawning directly) so tests can replay recorded output. Return
`status: "unavailable"` with an install hint when your tool is missing, and throw
when it breaks. A shipped scanner wins a name clash, a file that fails to load is
skipped and reported in `status`, and a finding may use any category except
`availability`; `client-secrets` and `sensitive-files` are the two Socrates SOC-0002
reads.

Environment overrides, for tests: `SCANRUN_HOME` (config, last-run record, user
adapters), `SCANRUN_ADAPTER_DIR`, `SCANRUN_SHIPPED_ADAPTER_DIR`, and
`ACHILLES_SCANNER_LEDGER_PATH`. `ScanRun.ts run` exits 1 when the config or ledger
cannot be read or written; a scanner that fails is shown by `status` (exit 1) but
does not stop the sync from mirroring what the others found.

## The flowing system (2026-09-15)

Finding and filing were never the gap: entries got tickets within minutes and
then waited on manual remediation. The loop now has a back half, by fix class:

- **auto** closes itself on evidence inside the hourly sync — the browser-patch
  leg, Socrates instance-gone — and shows in the morning email as "closed itself".
- **agent** is worked every night: a worker prepares a patch in a clean clone,
  tests it there, and the morning email lists it as ready. A project patch is
  never applied unattended: one word from the principal ("apply them") lands
  the batch on main, and each repo's gated deploy ships it. The one exception
  is a LifeOS-install patch, which `applyPatch` lands on main unattended after
  its gate-path, index, review and test checks. Nothing else is written to a
  live tree.
- **human** is the real ask: decisions, credentials, dashboards. The email
  says exactly what is needed, and nothing else is hidden in the same list.

The number the loop is measured on is time-to-close per class
(`achilles stats`, Pulse `/api/achilles`): anything auto or agent older than
a day is the system failing, not the principal.

## Anti-doctrine

Achilles never deploys or pushes on its own; the principal's one word ships a
prepared batch. Auto-class closes need tool evidence of the exact condition
(never a wording change); agent-class work only ever lands as a tested patch
through `apply`. The scheduled legs never voice-notify (headless channel). The
registry never stores secrets (write-time invariant). The Workflows scanner stays
the scanner — Achilles tracks, it does not probe.
