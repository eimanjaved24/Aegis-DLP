# PII / Sensitive Data Discovery — API Contract

Covers the manager-side API surface for the PII / sensitive-data discovery
feature: what already exists (agent ingest), and what this document adds
(console read access). No migration, ingest route, or agent code is
duplicated or changed by this document or the work it describes — see
[Status & scope](#status--scope).

## Status & scope

The write path already exists and is verified end-to-end (see the
feature's own verification report: migration applied, 18/18 agent unit
tests, live VM run producing correct detections → incidents → alerts).
It lives on `feature/pii-file-discovery`, not yet merged to `main`.

This document describes that existing write path as-is, and adds the one
piece that was explicitly out of scope for that round: a console-facing
**read** API. No new migration was added (`0022_pii_discovery.sql` already
covers the full data model), and the existing ingest route
(`POST /api/agents/pii-scan-events`) was not modified.

## Data model

`policies` (migration 0006, widened by 0022):

| Column | Notes |
|---|---|
| `type` | now includes `'pii_discovery'` |
| `discovery_config` | `jsonb`, required (and must be a JSON object) when `type = 'pii_discovery'`. Shape (validated in `routes/policies.js`, not by a DB check): `{ location_types: [...], detectors: [...], custom_regex_rules: [{name, pattern}], custom_keyword_rules: [{name, keywords}], trigger: "on_change", unmatched_classification?: "public"\|"internal", min_confidence?: 0..1 }`. `detectors` takes any of `manager/server/src/lib/piiDetectionTypes.js`'s `BUILT_IN_DETECTORS`. `min_confidence` (migration 0034, also range-checked by the table) drops detections below it on the agent; absent = 0 |

`pii_scan_events` (migration 0022) — one row per agent-reported detection:

| Column | Type | Notes |
|---|---|---|
| `id` | uuid | PK |
| `endpoint_id` | uuid | FK → `endpoints.id`, resolved server-side from the agent's bearer token — **never sent in the request body** |
| `detection_type` | text | one of `card_number`, `iban`, `bank_account`, `national_id`, `phone`, `email`, `passport_number`, `customer_id`, `order_id`, `address`, `date_of_birth`, `custom_regex`, `custom_keyword` (widened by migration 0034; same list on `clipboard_events`/`screen_text_events`) |
| `rule_name` | text, nullable | required (non-null string) when `detection_type` is `custom_regex`/`custom_keyword`; the admin-defined rule name |
| `masked_value` | text | **the only form of the sensitive value that ever reaches this table** — the agent's detector masks before a match object is even constructed, so there is no code path for a raw value to arrive here |
| `confidence` | numeric(3,2) | 0.00–1.00, the detector's deterministic evidence score (not a probability; see README "Detectors, confidence and threshold"). Only checksum-validated matches reach 0.90+ |
| `risk_score` | int | 0–100 |
| `has_checksum` / `checksum_valid` | boolean | whether the detector applies a checksum (Luhn/IBAN mod-97) to this type, and whether it passed |
| `file_path` | text | raw path, **not hashed** — RLS + role/MFA gating is the access control on this table, not path hashing |
| `file_name` | text | |
| `extension` | text, nullable | |
| `location_type` | text | one of `desktop`, `downloads`, `documents`, `network_drive`, `usb` |
| `policy_id` | uuid, nullable | FK → `policies.id`, set null on policy delete |
| `occurred_at` | timestamptz | when the agent detected it |
| `event_id` | uuid, nullable, unique | agent-generated idempotency key (migration 0034); null from older agents |
| `content_source` | text, nullable | where the scanned text came from: `text` (file read as text) or the document extractor `docx` / `xlsx` / `pdf` (migration 0030); null from older agents |
| `created_at` | timestamptz | when the row was inserted |

Every insert is converted to an `incidents` row (`source = 'pii_discovery'`,
`action_taken = 'logged'`) and an `alerts` row (`severity = 'warning'` if
`checksum_valid`, else `'info'`) by the `incidentize_pii_scan_event`
trigger — no application code writes those tables for this feature.

## Endpoint 1 (existing): `POST /api/agents/pii-scan-events`

Agent-facing, unauthenticated by session — authenticated by device API
token. Not modified by this work; documented here for completeness since
the read endpoint below is a view over the same table.

**Auth:** `Authorization: Bearer <device-api-token>` → resolved to an
`endpoint_id` via `endpoint_secrets`. Invalid/missing token → `401`.

**Request:**
```json
{
  "events": [
    {
      "detection_type": "card_number",
      "rule_name": null,
      "masked_value": "************1111",
      "confidence": 0.96,
      "risk_score": 85,
      "has_checksum": true,
      "checksum_valid": true,
      "file_path": "C:\\Users\\synthetic\\Documents\\employee_records.txt",
      "file_name": "employee_records.txt",
      "extension": "txt",
      "location_type": "documents",
      "policy_id": null,
      "occurred_at": "2026-01-01T12:00:00Z"
    }
  ]
}
```
Up to 1000 events per batch. Every item is validated against the table
above (`validatePiiScanEventItem` in `routes/agents.js`) — the whole batch
is rejected (`400`) on the first invalid item, nothing partially inserted.

**Response:** `200 { "ok": true, "inserted": <n> }`. Empty `events` array →
`200 { "ok": true, "inserted": 0 }` without touching the database.

**Errors:** `400` (bad shape/validation, includes the offending field in
the message), `401` (bad/missing token), `500` (`{ "error": "internal error" }`,
no internals leaked).

**Idempotency** (migration 0034): each item may carry `event_id` (a UUID
the agent generates once, when it queues the detection). The route inserts
with `ON CONFLICT (event_id) DO NOTHING` (supabase-js
`upsert(..., { onConflict: 'event_id', ignoreDuplicates: true })`), so a
batch the manager stored but whose response the agent never received is
not stored -- or turned into incidents/alerts -- a second time when the
agent re-sends it. Items without `event_id` (older agents) are inserted as
before. An `event_id` that isn't a UUID rejects the batch (400). Separately,
the agent's 5-second content-hash cache in `FileActivityWatcher` still keeps
one logical file save from being scanned twice.

**Deployment order:** apply migration 0034 before deploying this server
version -- the insert names the `event_id` column.

**Security rules:** service-role Supabase client only; no
insert/update/delete RLS policy exists for `anon`/`authenticated` on this
table — only this token-authenticated route writes it. This route does
its own field validation only; it has no independent PII-detection
policy-gating (whether the file was ever read for scanning was already
decided on the agent before this call is ever made).

**Example (synthetic data):**
```bash
curl -X POST https://manager.example.com/api/agents/pii-scan-events \
  -H "Authorization: Bearer synthetic-device-api-token" \
  -H "Content-Type: application/json" \
  -d '{
    "events": [{
      "detection_type": "card_number",
      "masked_value": "************1111",
      "confidence": 0.96,
      "risk_score": 85,
      "has_checksum": true,
      "checksum_valid": true,
      "file_path": "C:\\Users\\synthetic\\Documents\\employee_records.txt",
      "file_name": "employee_records.txt",
      "extension": "txt",
      "location_type": "documents",
      "policy_id": null,
      "occurred_at": "2026-01-01T12:00:00Z"
    }]
  }'
```

## Endpoint 2 (new): `GET /api/pii-scan-events`

Console-facing read of the table above, for the SOC dashboard. This is
the piece that was genuinely missing — `file_events` and
`browser_upload_events` both already had a console list route;
`pii_scan_events` didn't.

**Auth:** `Authorization: Bearer <supabase-session-jwt>` (`requireAuth`) +
`requireRole(null)` — any authenticated profile, same "visibility, not a
privileged action" reasoning as the file-events/browser-upload-events list
routes. RLS (`session_meets_role_requirements()`) still applies underneath.

**Query params** (all optional):

| Param | Type | Notes |
|---|---|---|
| `page` | int | default 1 |
| `pageSize` | int | default 50, clamped 1–200 |
| `endpoint_id` | uuid | |
| `detection_type` | enum | see table above |
| `location_type` | enum | see table above |
| `checksum_valid` | `"true"` \| `"false"` | |
| `policy_id` | uuid | |
| `risk_min` / `risk_max` | int 0–100 | inclusive range; `risk_min > risk_max` is a `400` |
| `from` / `to` | ISO date | filters on `occurred_at` |

**Response:**
```json
{
  "data": [
    {
      "id": "...",
      "endpoint_id": "...",
      "detection_type": "card_number",
      "rule_name": null,
      "masked_value": "************1111",
      "confidence": 0.96,
      "risk_score": 85,
      "has_checksum": true,
      "checksum_valid": true,
      "file_path": "C:\\Users\\synthetic\\Documents\\employee_records.txt",
      "file_name": "employee_records.txt",
      "extension": "txt",
      "location_type": "documents",
      "policy_id": null,
      "occurred_at": "2026-01-01T12:00:00Z",
      "created_at": "2026-01-01T12:00:01Z",
      "endpoints": { "hostname": "...", "display_name": "...", "logged_in_user": "..." }
    }
  ],
  "page": 1,
  "pageSize": 50,
  "total": 1
}
```
Only `masked_value` is ever returned — same guarantee as storage, since
this route selects `*` off a table that structurally cannot hold a raw
value.

**Errors:** `400` (invalid filter, message names the field), `401`
(missing/invalid session), `403` (no profile / MFA required and not
satisfied, from `requireRole`), `500` (`{ "error": "internal error" }`).

**Example (synthetic data):**
```bash
curl -G https://manager.example.com/api/pii-scan-events \
  -H "Authorization: Bearer <supabase-session-jwt>" \
  --data-urlencode "detection_type=card_number" \
  --data-urlencode "risk_min=70" \
  --data-urlencode "pageSize=25"
```

## Known gaps (by design, not oversight)

- No route-level (HTTP) test coverage for either endpoint — this repo has
  none for any agent-facing insert route (`print-events`,
  `browser-upload-events`, `file-events` included) or console list route;
  test coverage here follows the same convention (pure-function unit tests
  for validation/query-parsing, via `node --test`), not a new supertest-based
  integration layer.
- No server-side "reject raw PII" pattern check on `masked_value`. The
  design relies on the agent's detector never constructing a raw value in
  the first place (see the `masked_value` row above) rather than a
  regex heuristic on the manager side trying to catch one that leaked
  through. Revisit if that assumption ever needs a second line of defense.
