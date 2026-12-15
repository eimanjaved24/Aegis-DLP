# Enforcement Result Logging

## Table `public.enforcement_results` (migration 0061)

One immutable row per result produced by an agent's engine.

- `id` = the agent's result id → ingest is idempotent (`on conflict do nothing`).
- Columns: request id, endpoint, origin, source module, action, target type,
  target id, status, attempted, verified, result code, explanation,
  failure reason, decision id, policy id / version / content hash, reason
  code, remote command id, user SID, adapter name / version, requested /
  started / completed times, duration, metadata (≤ 8 KB object; the agent caps
  it at 16 keys × 256 characters), received_at.
- Database checks: verified ⇒ attempted; a remote result names its command
  (except integrity failures); policy version and content hash come together.
- **No content**: no file bytes, no clipboard text, no screenshot data.
  Target ids are paths / PIDs / device ids.
- Indexes: endpoint + time, time, policy + version, decision, command, status + time.
- Immutable: an update trigger raises; deletes only via endpoint cascade.
- RLS: select for admin / auditor / super_admin meeting
  `session_meets_role_requirements()` (MFA). `authenticated` has SELECT only;
  writes come from the manager's service role.

## Ingest

- `POST /api/agents/enforcement-results` (agent token): ≤ 200 results,
  each validated (`validateEnforcementResult`); a result naming another
  endpoint's command → 400. Returns `{ inserted }`.
- The final command ack also carries the result (same id, so a later batch
  upload of the same result inserts nothing).

## Agent side

`EnforcementResultQueue` (DPAPI-encrypted JSONL, 20 000 max) →
`EnforcementResultUploader` every 30 s, batches of 100; a failed upload keeps
the batch for the next try.

## Console API (`routes/enforcement.js`, admin / auditor / super_admin)

`GET /api/enforcement/results` (filters: endpoint, status, action, origin,
source module, command, decision, verified, from/to; paged),
`GET /api/enforcement/summary?days=`, `GET /api/enforcement/results/:id`
(with command and history; the integrity code is not returned),
`GET /api/enforcement/commands`, `GET /api/enforcement/commands/:id/history`.

## Integration with the Event and Risk engines

No competing schema is introduced: per-module tables keep their own
enforcement columns (`usb_device_events.enforcement_status`, print outcome,
browser upload enforcement, …), which the colleague branch
`origin/feature/ueba-event-risk` already consumes in `eventRiskAdapters.js`.
Contract:

1. Modules keep writing their own event rows and enforcement columns
   unchanged — the Event Engine continues to correlate from them.
2. `enforcement_results` is the authoritative *what was executed* record.
   It joins to events by `decision_id` (local policy) and to commands by
   `remote_command_id`; `source_module` uses the Event Engine's source names
   (`usb`, `bluetooth`, `print`, `browser_upload`, `clipboard`,
   `screenshot`).
3. The Risk Engine may read `enforcement_results` (e.g. failed or
   unverified blocks raise residual risk) but never writes to it or triggers
   enforcement.
4. **Migration numbering conflict**: that branch also uses
   `0059_event_risk_scores.sql` and `0060_event_risk_attribution.sql`, which
   collide with the pushed `0059_policy_versioning.sql` /
   `0060_policy_decision_provenance.sql` on main. It must be renumbered (after 0061) before it is
   merged. That branch was not modified.
