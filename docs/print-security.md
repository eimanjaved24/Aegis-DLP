# Print Security

Print security watches print jobs on Windows endpoints, identifies the printer,
destination, document and user, optionally reads the job's spooled content for
sensitive data, scores the risk, decides per job whether to allow or block it,
and logs every decision. Monitoring, content inspection and enforcement are
separate switches: turning blocking off never turns monitoring off.

> **Windows limitation, read first.** Blocking works through the Print
> Spooler API: the agent sees a job once it has been submitted (spooled),
> pauses it, decides, then deletes or resumes it. A job can start printing
> before the pause lands (printers default to "start printing immediately").
> Nothing here is described as guaranteed pre-print prevention. A job is
> reported **blocked** only when Windows confirms its deletion *and* it was
> never seen printing; otherwise it is **attempted** with
> `possible_leakage = true`.

## Policy controls

| Policy type | What it does | Default settings |
|---|---|---|
| `monitor_printing` | Logs every job (allowed and blocked) with printer/destination, user, document metadata, inspection result, risk and the decision the policy *would* make. Never pauses or deletes. | Content inspection **off** unless `print_config.inspect_content = true`. |
| `block_sensitive_printing` | Decides each job (rules, content, risk) and deletes the ones the decision blocks. Without `monitor_printing` it reports only the jobs it blocks or fails to block. | Content inspection **on**; sensitive content blocked; everything else allowed. |
| `block_printing` (legacy) | **Unchanged behavior**: deletes every job, never reads content. Wins over the other two when it applies. | — |

Existing `block_printing` deployments keep exactly their posture after the
upgrade. Their events now also carry printer/destination/user metadata and an
honest enforcement result. To move to per-job decisions, disable
`block_printing` and enable `block_sensitive_printing` (plus `monitor_printing`
to log allowed jobs).

### `print_config` (on `monitor_printing` / `block_sensitive_printing`)

All keys are optional. When both policies apply, each key is taken from
`block_sensitive_printing`'s config, then `monitor_printing`'s, then the default.

| Key | Values | Default |
|---|---|---|
| `inspect_content` | boolean | on with `block_sensitive_printing`, else off |
| `detectors` | subset of the detectors below | all |
| `min_confidence` | 0-1; weaker findings are dropped | 0.6 |
| `block_min_risk` | 0-100; findings at/above -> **sensitive** | 50 |
| `alert_min_risk` | 0-100 (≤ `block_min_risk`); findings at/above -> **suspicious** | 25 |
| `sensitive_action` / `suspicious_action` | `allow` / `block` | `block` / `allow` |
| `unclassified_action` | action when content could not be (fully) inspected | `allow` |
| `default_action` | action for clean / low-risk jobs | `allow` |
| `allow_rules_override_sensitive` | let an allow rule exempt sensitive content | `false` |
| `allowed_printers` / `blocked_printers` | printer names, `*` wildcard (≤ 200) | — |
| `allowed_users` / `blocked_users` | user names or patterns; the domain part is ignored | — |
| `allowed_apps` / `blocked_apps` | **refused** by the API when non-empty -- see "Attribution" | — |
| `allowed_destinations` / `blocked_destinations` | destination types below | — |
| `hold_jobs_for_inspection` | pause jobs while judging them (blocking only) | `true` |
| `max_inspect_mb` | 1-200 | 50 |
| `inspect_timeout_seconds` | 5-120 | 30 |

The console's policy form shows monitoring / inspection / enforcement
separately and asks for confirmation before saving a blocking policy that
blocks broadly (default action block, unclassified action block, suspicious
action block, `*` in a block list, or all local/network printers blocked).

## Architecture and data flow

```
Print Spooler ──change notification──▶ PrintJobMonitor (watch thread per printer; 30 s rescan + poll)
                                         │ new job (deduplicated by printer|job id|submitted time)
                                         ▼
                                   PrintJobProcessor.Observe   — classify destination, resolve session,
                                         │                       pause the job if enforcement may delete it
                                         ▼ bounded queue (500), 2 dedicated worker threads
                                   PrintJobProcessor.Process
                                     wait for spooling → PrintContentInspector → PrintSensitiveDetector
                                     → PrintRiskScorer → PrintPolicyEvaluator → delete / resume → event
                                         ▼
                                   PrintEventQueue (DPAPI-encrypted, bounded 20 000)
                                         ▼ PrintEventUploader (every 30 s, always running)
                       POST /api/agents/print-events  (idempotent on event_id)
                                         ▼
                       print_events ──trigger──▶ incidents + alerts
                                         ▼
                       GET /api/print-events ──▶ console "Print Activity"
```

Agent files (`agent/Services/`): `PrintSecurity.cs` (policy snapshot, settings,
destination classifier, evaluator, risk scorer), `PrintSensitiveDetector.cs`,
`PrintContentInspector.cs`, `PrintSpooler.cs` (the `IPrintSpooler` abstraction),
`WindowsPrintSpooler.cs` (winspool.drv), `PrintJobProcessor.cs`,
`PrintJobMonitor.cs`, `PrintEventUploader.cs`, `PrintEventQueue.cs`.
Server: `manager/server/src/lib/printSecurity.js`, `routes/agents.js`
(`/print-events`, `/policy`), `routes/printEvents.js`, `routes/policies.js`,
migration `0038_print_security.sql`. Console: `PrintSecuritySettings.jsx`,
`lib/printConfig.js`, `PrintActivityPage.jsx`.

**Reliability.** A failed wait or re-arm on a printer's notification handle
(printer removed, spooler restarted) ends that watch thread -- it is never
retried in a loop; the next rescan re-attaches it. The rescan also polls every
printer's jobs, so a missed notification delays a job by at most one interval.
Printer driver/port changes are picked up on the rescan. Each job is observed
and enforced at most once. On stop (policy off, service shutdown) watches are
closed, workers cancelled, and every job the agent paused without deciding is
resumed (never left paused). If the decision queue is full, a held job is
released unjudged and logged as an error.

## Identification

**Printer** (`printer_meta`): name, normalized id (`\\srv\HR` -> `srv/hr`),
server, share, port, port monitor (EnumPorts), driver, datatype, network /
shared / local attributes, whether the queue starts printing only after the
last page is spooled, and the metadata status (`complete`, `partial`, `name_only`).

**Destination** (`destination_type`, `destination_confidence`,
`destination_evidence`) is classified from driver, port, port monitor and
attributes -- never from the printer's display name:

| Type | Evidence used |
|---|---|
| `pdf_virtual` | known PDF drivers (Microsoft Print To PDF, Adobe PDF, PDFCreator, ...) = high; driver name containing "PDF" = medium |
| `xps_virtual` | Microsoft XPS Document Writer driver or `XPSPort:` |
| `other_virtual` | OneNote, fax (`SHRFAX:`), Microsoft Software Printer Driver, `nul:` port |
| `file` | `FILE:` / `PORTPROMPT:` ports, or a port that is a file path |
| `network` | printer connection / network attribute (the device behind a print server is **not** visible and not claimed), Standard TCP/IP, WSD and IPP ports |
| `local_physical` | USB / LPT / COM / DOT4 ports |
| `unknown` | anything else, or no metadata (low confidence; adds no risk) |

**Document** (`document_meta`): title as Windows reports it (`document_name`),
job id, size, total pages and pages printed when the driver reports them,
copies (DEVMODE), datatype, spool format. **The spooler does not report a
source file path**; it is never guessed from the title
(`source_path_status = not_provided_by_spooler`), and no file is opened because
a title looks like a path.

**User and context** (`user_context`): the job owner (user name without
domain), the submitting machine, and the session -- resolved by matching the
owner against the machine's sessions and recorded only when exactly one
matches (`matched_single_session`; otherwise `ambiguous`,
`no_matching_session`, `remote_submission`, `unavailable`). The agent's own
LocalSystem identity is never used as the user.

**Attribution.** Windows does not report which process submitted a print job:
the spooler's job records (`JOB_INFO_1/2/4`), change notifications and the
PrintService event log carry the owner, machine and document title, never
the client process, and no supported API exposes it. Guessing (the
foreground window, the document title such as "Microsoft Word - x.docx",
or a process-creation trace) would be unreliable, so `application` is always
null with `application_attribution = "unavailable: ..."`, and there are **no
application rules**:

* the API refuses a non-empty `allowed_apps` / `blocked_apps` with "Windows
  does not report which application submitted a print job, so application
  rules cannot be enforced"; the console doesn't offer them and says why;
* a config that already holds app rules (written directly to the table) is
  shown in the console as "never enforced" and the rules are dropped on the
  next save; the agent ignores them (the evaluator only applies app rules
  with reliable attribution) and logs a warning;
* ingest refuses an event whose decision cites an application rule
  (`blocked_app` / `allowed_app` / `app:...`) without an attributed
  application.

Use printer, user or destination rules, or content inspection, instead.

## Content inspection

Only the job's own spool data is read: from the spooler by job id
(`OpenPrinter("printer,Job n")`, `ReadPrinter`), or from its spool file
(`FPnnnnn.SPL`) if the spooler refuses. The file's number is not always the
job id, so it is not used first. The copy is held in memory only. Data is read
only when inspection is enabled, after spooling finishes (bounded wait), within
size/character/time limits.
Nothing is executed and nothing external is resolved (XML with DTDs
prohibited and no resolver; ZIP parts size- and ratio-capped). The text goes
only to the detector and is never stored, logged or uploaded.

| Spool data | Result |
|---|---|
| XPS (v4 / XPS drivers incl. Microsoft Print to PDF, XPS Writer), incl. interleaved pieces | text from `Glyphs UnicodeString` |
| NT EMF spool (most v3 GDI drivers), plain EMF | text from `EMR_EXTTEXTOUTW/A` and `EMR_SMALLTEXTOUT` |
| PDF, plain text | text layer / text |
| PCL, PostScript, PJL, unknown | `unsupported_format` -- never reconstructed |
| text drawn as glyph indices only | `unsupported_format` (cannot be recovered without OCR) |
| some glyph-index runs, images, limits hit | `partially_inspected` |

Statuses: `inspected`, `partially_inspected`, `unsupported_format`,
`source_unavailable` (no spool file -- finished, deleted, or spooled on a
server), `inspection_failed` (access denied, timeout, oversized, malformed),
`not_enabled`. Nothing found is **clean** only when fully `inspected`;
everything else without findings is **unclassified**, and
`unclassified_action` applies -- an uninspectable job is never assumed safe.

No OCR: image-only pages are reported, not read. OCR on every job is too
expensive for endpoint hardware and is not offered without a separate policy
and resource limits.

**Privileges.** Reading spool files needs LocalSystem (the agent service's
account) or administrator rights. Run interactively without elevation, every
inspection is `inspection_failed: access denied ...`.

### Detectors

Card numbers (Luhn, test numbers ignored), IBAN (mod-97), bank account
numbers (after an account label), national identity numbers (CNIC), email
addresses, phone numbers, passwords (literal values), connection strings with
passwords, API keys (AWS, GitHub, GitLab, Slack, Stripe, Google, ...),
secret/token assignments (high-entropy), JWTs, bearer tokens, private-key
blocks. Findings near "test / sample / example" wording are downgraded.
Each finding is one distinct masked value with an occurrence count; the same
value printed 40 times is one finding. The low-level matching is the same
pure, tested matcher used for clipboard text, called with print's own
detector set and thresholds; no other module's policy is involved.

## Risk scoring

A score from 0 to 100, separate from policy (verdicts compare it to the
configured thresholds):

| Factor | Points |
|---|---|
| strongest finding: base × (0.5 + 0.5 × confidence); bases: private key 65, credentials/secrets 60, card 55, IBAN/bank account 50, national id 45, email/phone 10 | up to 65 |
| each further kind of high-value data | +5 (max +15) |
| each further distinct high-value value | +2 (max +10) |
| destination file / PDF / XPS / other virtual; network | +10; +5 |
| ≥ 20 pages; ≥ 100 pages; ≥ 5 copies | +5; +10; +5 |
| earlier sensitive jobs by the same user within an hour: 1; 2+ | +5; +10 |

No findings -> 0 (destination, size and history only add to a finding's risk;
missing metadata adds nothing). The score is capped at 49 when the strongest
finding's confidence is below 0.6 and at 74 below 0.8, so weak evidence never
becomes critical. Bands: low < 25 ≤ medium < 50 ≤ high < 75 ≤ critical.
Every point comes with a reason (`risk_reasons`).

## Policy precedence

First match wins:

1. legacy `block_printing` -> block
2. any block rule (printer, user, destination; application only with reliable attribution) -> block
3. sensitive content -> `sensitive_action`, unless an allow rule matches **and** `allow_rules_override_sensitive` is on
4. any allow rule -> allow
5. suspicious content -> `suspicious_action`
6. content not inspected (unclassified) -> `unclassified_action`
7. `default_action` (clean / low-risk jobs)

Block rules always beat allow rules. By default an allow rule cannot exempt
sensitive content.

## Enforcement

* **Hold**: when blocking is on and the decision may block the job, it is
  paused on arrival (`hold_result`: `released`, `release_failed`,
  `hold_failed`, `deleted`). A job the user paused is never resumed by the agent.
* **Delete and confirm**: `SetJob(DELETE)`, then re-read the job up to five
  times. `enforcement_result`:
  `succeeded` (gone/deleting and never seen printing) -> outcome **blocked**;
  `failed` (SetJob refused, e.g. access denied; the hold is released),
  `unconfirmed` (accepted but still queued),
  `too_late` (already gone, or it had started printing) -> outcome **attempted**,
  `possible_leakage = true`.
* Monitoring alone records `decision = block` with `would_block = true` and
  outcome **allowed** -- nothing is touched.
* **Earliest enforceable point** is the spooler's add-job notification. Setting
  a printer to "Start printing after last page is spooled"
  (`starts_after_last_page` in `printer_meta`) widens the window; it is not
  required. No print driver, port monitor, kernel driver or system hook is installed.

## Events, incidents and privacy

`print_events` (migration 0012 + 0038) stores one row per job with the fields
above plus `event_id` (deterministic per machine and job, unique: a re-sent
batch or a re-observed job is ingested once), `job_key`, `lifecycle`,
`decision`, `decision_reason`, `matched_rule`, `policy_source`, `policy_id`,
`policy_hash`, `findings`, `verdict`, `confidence`, `risk_score`,
`risk_band`, `risk_reasons`, `submitted_at`, `observed_at`. Older agents'
rows (blocked/attempted, no `event_id`) are stored and incidentized exactly
as before.

Incidents (`incidentize_print_event`): **blocked** -> incident (warning,
critical at risk ≥ 75); **attempted** -> incident ("may have printed";
critical when sensitive); **allowed with sensitive/suspicious content** ->
incident with `action_taken = allowed`; other allowed jobs are only logged.
Reports count violations (blocked, attempted, allowed-sensitive), not every
logged job.

Never stored or uploaded: document text, spool data, raw card numbers,
passwords, tokens or keys (findings must be masked -- the API and the table
both refuse values without a mask or with a 9+ digit run), source paths.
Agent log lines carry metadata only.

## Deployment

1. Apply `manager/supabase/migrations/0038_print_security.sql` (after 0034-0037)
   to the Supabase project **before** deploying the server: the server reads
   and writes the new columns. Paste the file into the dashboard's SQL Editor
   and run it once (the file is idempotent: `if not exists` / `drop ... if
   exists` throughout), or `supabase db push` with a linked project. Then
   confirm: `select print_config from policies limit 0;`,
   `select event_id, decision, risk_score, findings from print_events limit 0;`
   and `select public.print_alert_severity('blocked', 'sensitive', 80);` all succeed.
   Hosted status (checked 2026-10-11, read-only through the REST API):
   0034-0037 marker columns present, **0038 not applied**.
2. Deploy the server and console, then the agent (runs as LocalSystem; needs
   no new privileges, drivers or packages).
3. Older agents keep working against the new server (their events use the
   0012 shape).

## Tests and safe live testing

* Agent: `dotnet test EndpointDlp.Agent.Tests --filter "FullyQualifiedName~Print"`
  (fake spooler: monitoring vs. enforcement, rules and precedence, inspection
  outcomes, enforcement results, deduplication, spooler restarts, printer
  changes, shutdown, legacy compatibility; inspector on real GDI-recorded EMF,
  XPS incl. interleaved parts, PDF; detector, scorer).
* Server: `node --test test/printSecurity.test.js test/printConfigForm.test.js`
  (PGlite with every migration: validation, legacy payloads, persistence,
  masking, idempotency, incidents, policy delivery, form round-trip).
* Live: on a test machine, print to **Microsoft Print to PDF** (never a
  physical printer you depend on) with a `monitor_printing` policy, then a
  `block_sensitive_printing` policy blocking that printer; check
  `[PRINT]` lines in `agent.log` and the Print Activity page. Content
  inspection only works when the agent runs as the service (LocalSystem).
* Live content inspection under the service identity:
  `agent/tools/Verify-PrintInspection.ps1` (elevated prompt; installed agent,
  manager with 0038, a default `block_sensitive_printing` policy).
  `-Step Submit` prints five synthetic jobs to Microsoft Print to PDF (GDI
  sensitive and benign, XPS_PASS sensitive, RAW plain text, RAW PCL);
  `-Step Check -ManagerEnv manager\server\.env` reports each job's
  inspection status, masked findings, confidence, risk, decision and outcome
  from `print_events`, whether blocked jobs left no output, and scans
  `agent.log`, the queue files, the outputs and the stored rows for the raw
  synthetic values. It never changes spool-folder permissions.

## Verification status

"Live" = run on a real Windows 10 machine against the real Print Spooler with
Microsoft Print to PDF (no physical printer), from a non-elevated user
session, with the agent's monitor, processor, spooler adapter and encrypted
queue; the queued events were then posted through the real
`/api/agents/print-events` route into PostgreSQL (PGlite) with every
migration applied.

| Area | Unit-tested | Integration (route + PostgreSQL) | Live |
|---|---|---|---|
| Job detection, printers added/removed, dedup, spooler restart, shutdown | yes (fake spooler) | -- | detection of 5 jobs on 6 watched printers; monitor start/stop |
| Printer / destination identification | yes | stored + validated | all 6 local printers classified (PDF, XPS, OneNote, fax, 2x DOT4 local) |
| Document / user / session metadata | yes | stored + validated | title, job id, pages, copies, session (matched single session) |
| Policy evaluation and precedence | yes | -- | printer rule, unclassified-content rule, default allow |
| Per-job allow / block, confirmed deletion | yes (success, failure, unconfirmed, too late) | outcome/enforcement consistency enforced | blocked jobs deleted (no PDF written); allowed jobs held and released (PDF written) |
| Content inspection (XPS, EMF, PDF, text; unsupported formats) | yes (real GDI EMF, XPS incl. pieces, PDF) | -- | **not on spool files**: a non-elevated session cannot read the spool directory -- reported as `inspection_failed: access denied ... LocalSystem`. The inspector was run on a WPF-generated XPS (the exact bytes an XPS_PASS job spools) and found the synthetic card number, masked. |
| Detectors, masking, false positives | yes | masked-only enforced by API and table | -- |
| Risk scoring | yes | band/score consistency enforced | -- |
| Event logging, idempotency, incidents/alerts | -- | yes | 5 live events ingested once (re-sent batch deduplicated), 3 incidents for the 3 blocked jobs, no raw card data stored |
| Legacy `block_printing` | yes | legacy rows + incidents unchanged | every job deleted, content not read |
| Console settings / Print Activity | form <-> API round-trip | -- | browser walkthrough (below) |
| Application rules | evaluator ignores unattributed apps; API, form and ingest refuse them | refused by the running API | -- |

**Browser walkthrough (2026-10-11).** Microsoft Edge (headless, driven by
Playwright) against the console dev server, the manager, and a local
Supabase stack (Docker; all 37 migration files applied by the Supabase CLI
to the Supabase Postgres image). Sign-in with password + TOTP (super_admin)
and as `read_only`. Checked: create a `block_sensitive_printing` policy;
inline validation (thresholds, invalid rule entries) and the browser's
range check; the broad-blocking confirmation; save -> reload -> reopen shows
the stored values; an edit reaches the agent's `/api/agents/policy` with a
new resolved hash; the application-rules notice; Print Activity loading,
list, outcome/content filters, job details (masked findings, risk reasons,
"application not reported"), the error state, and no raw values in the page;
`read_only` sees policies and activity but no create/edit and gets 403 on
writes. The events shown were real agent output: 5 from the live spooler
run above and 2 built by the agent's processor from synthetic spool data
(fake spooler), all posted through the agent route.

Not verified live: spool-content inspection under LocalSystem (the
installed service here is an older build and this session is not elevated;
run `Verify-PrintInspection.ps1`), the hosted Supabase project (0038 not
applied), network/print-server queues, physical printers, and EMF-spooling
(v3) drivers.
