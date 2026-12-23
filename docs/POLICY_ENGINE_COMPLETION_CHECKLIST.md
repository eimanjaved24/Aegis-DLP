# Policy engine: completion checklist

Legend: **Done**, **Partial** (works, with a stated gap), **Not done**.

## Versioning and rollback

| Item | Status | Evidence |
|---|---|---|
| Immutable version history, full snapshots | Done | `policy_versions`, append-only trigger; tests |
| Version created in the same transaction as the change | Done | BEFORE/AFTER triggers on `policies` |
| Sequential per-policy versions, concurrency-safe | Done | row lock + unique `(policy_id, version)` |
| No version for a no-op save | Done | test |
| Author and change reason per version | Done | `updated_by`, `change_note`; form field |
| History survives deletion | Done | delete tombstone, no FK; test |
| Rollback creates a new version, never rewrites | Done | `policy_rollback()`; USB v1–v4 test |
| Rollback validated against today's rules | Done | `validatePolicyInput` before the RPC; 422 test |
| Rollback restricted to admin/super_admin with MFA | Done | `requireRole`; 403 tests; RPC service-role only |
| Rollback audited and alerted | Done | `policy.update` + `operation: rollback`; `policy_changed` alert |
| Compare two versions | Done | `/versions/compare` |
| Agents pick up a rollback and ack it | Done (integration-tested) | `resolved_hash` changes; agent download test |
| Console: history, compare, restore, sync after restore | Done (not exercised in a browser) | `PolicyVersionsModal.jsx` |

## Hashing

| Item | Status | Evidence |
|---|---|---|
| Content-based, deterministic policy hash | Done | `policy_content_hash()`; DB and JS parity tests |
| Excludes name and timestamps; covers all behaviour fields | Done | tests |
| Effective-set hash over content, not timestamps | Done | v2; no-op-save test |
| Hash and version visible to the agent | Done | `version`, `content_hash`, `hash_version` |

## Central evaluator

| Item | Status | Evidence |
|---|---|---|
| Shared decision contract (`PolicyDecision`) | Done | `PolicyEvaluation.cs` |
| Service in DI, used by real modules | Done | USB, Bluetooth, Print |
| Decisions identical to before | Done | parity tests + existing suites (1556 agent tests) |
| Failure handled per module, never silent allow or block | Done | fail-static (USB, BT), existing release path (print); tests |
| Decision provenance on events (version, content hash, decision id) | Done for 3 modules | 0060; ingest tests |
| Screenshot, browser upload, clipboard on the evaluator | **Not done** | `POLICY_ENFORCEMENT_MIGRATION.md`, "Next group" |
| Legacy and monitoring-only types | Documented exceptions | migration matrix |
| Provenance shown in the console event views | **Not done** | stored and queryable only |

## Delivery

| Item | Status |
|---|---|
| Migrations 0059 and 0060 applied to hosted Supabase | **Not done** (not authorised) |
| Live agent validation | **Not done** (installed agent not touched) |
| Commit, push, deploy | **Not done**: awaiting approval |
