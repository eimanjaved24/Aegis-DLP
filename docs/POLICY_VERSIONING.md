# Policy versioning and rollback

Migration `manager/supabase/migrations/0059_policy_versioning.sql`, routes in
`manager/server/src/routes/policies.js`, UI in
`manager/frontend/src/components/PolicyVersionsModal.jsx`.

## Model

| Object | Purpose |
|---|---|
| `policies.version` | Per-policy version number, starting at 1 and increasing by 1. Allocated by the database, never by a client. |
| `policies.content_hash` | SHA-256 of the policy's behaviour content (see `POLICY_HASHING.md`). Always recomputed by the database. |
| `policies.updated_by`, `policies.change_note` | Who made the next version, and why. Written by the API with each change. |
| `public.policy_versions` | One immutable full snapshot per version. |

Each `policy_versions` row holds:

- the policy id and version;
- the operation: `baseline`, `create`, `update`, `rollback` or `delete`;
- the full row snapshot (`to_jsonb(policies)`, every column) and its content hash;
- the name, type and enabled flag, so a list needs no JSON parsing;
- the author id and change note;
- `previous_version`, and for a rollback `restored_from_version`;
- `created_at`.

There is no foreign key to `policies`, so the history outlives a deleted
policy. There is no foreign key to `profiles` either, so deleting a user does
not rewrite history.

## How a version is created

Two triggers on `policies` create versions inside the same transaction as the
write. A policy change and its version row therefore commit or roll back
together. This matters because supabase-js has no client-side transactions.

- **BEFORE INSERT/UPDATE** (`policies_version_before`):
  - recomputes `content_hash`;
  - an INSERT is version 1;
  - an UPDATE is `old.version + 1` only when the content hash or the name changed;
  - otherwise the version is kept. A PATCH that only bumps `updated_at` creates no version.
- **AFTER INSERT/UPDATE/DELETE** (`policies_version_after`):
  - inserts the version row;
  - a DELETE records a `delete` tombstone as `old.version + 1`, with the last state and the deleting user.

Concurrency: an UPDATE takes the policy's row lock, so two concurrent edits are
serialised and the second sees the first one's version. The unique key
`(policy_id, version)` is a backstop: two inserts of the same number cannot both
commit.

Immutability: a trigger refuses UPDATE, DELETE and TRUNCATE on
`policy_versions` for every role, including the service role and the table
owner. RLS and grants give `authenticated` read access only (same rule as
`policies`: `session_meets_role_requirements()`, so admins need MFA). Nobody
outside the database functions can insert.

Backfill: every existing policy gets `content_hash`, version 1 and a `baseline`
version row. Re-applying the migration changes nothing (tested).

## Rollback

`POST /api/policies/:id/rollback { version, change_note? }`, admin or
super_admin only, MFA required (`requireRole`).

1. The policy must exist. A deleted policy returns 404; its history stays readable.
2. The target version must exist and must not be a `delete` record.
3. If the target version is the current one, the API returns 409.
4. The snapshot is re-validated with today's `validatePolicyInput`: a group or
   endpoint that no longer exists, or a config that today's rules refuse, gives
   422 and nothing changes.
5. `public.policy_rollback(policy, version, actor, note)` (`SECURITY DEFINER`,
   executable by `service_role` only):
   - locks the row;
   - applies every behaviour column and the name from the snapshot;
   - marks the transaction as a rollback (`set_config(..., true)`), so the
     AFTER trigger records operation `rollback` and `restored_from_version`;
   - raises 22023, which the API returns as 409, when the policy already matches the snapshot.
6. The result is a NEW version. The USB example: v1 log, v2 block, v3 block with
   an exception; rolling back to v1 creates v4 equal to v1, and v1–v3 are untouched.
7. An `info` alert (`policy_changed`) and an audit row are written. The audit row
   is `policy.update` with `new_value.operation = 'rollback'` and
   `restored_from_version`. The `audit_logs` action list was deliberately left
   unchanged: adding a new action would have meant restating the constraint
   that two UEBA schema tests assert exactly.

Agents receive the restored policy through the normal poll. The content hash
changes, so the effective-set hash changes and the agent re-applies and
acknowledges. The console must not treat a rollback as effective until the
endpoints show as synced. The history dialog says so and shows the sync count.

## API

| Route | Roles | Returns |
|---|---|---|
| `GET /api/policies/:id/versions` | any signed-in role | versions (newest first), current version and hash, `deleted` flag; author e-mail only for admin, super_admin and auditor |
| `GET /api/policies/:id/versions/:version` | any signed-in role | one version with its snapshot |
| `GET /api/policies/:id/versions/compare?from=&to=` | any signed-in role | field-level changes (with the changed keys inside a config), `behaviour_changed` |
| `POST /api/policies/:id/rollback` | admin, super_admin | the restored policy and its new version |
| `POST /api/policies`, `PATCH /api/policies/:id` | admin, super_admin | as before; the response now includes `version` and `content_hash`; optional `change_note` (at most 500 characters, no control characters) |

## Console

On the Policies page, each row shows a Version column with `vN` and a History
button. The History dialog has:

- the version list (operation, author, time, short content hash, change note);
- a "Changes" comparison against the previous version;
- "Restore" (admins only), which asks for confirmation, takes an optional
  reason, and reports the new version plus the sync progress.

The policy form has an optional "Reason for change" field.

## Rules for later migrations

A new `policies` column that changes agent behaviour must be added to:

- `public.policy_content()`;
- `CONTENT_FIELDS` in `manager/server/src/lib/policyHash.js`;
- `public.policy_rollback()`;
- `RESTORABLE_FIELDS` in `routes/policies.js`.

Otherwise it is not versioned, hashed or restored.

## Deployment notes

- Apply 0059, then 0060, before deploying the manager code that uses them.
  They were **not** applied to hosted Supabase as part of this work.
- The effective-set hash changes format (v1 to v2). Right after deployment,
  every endpoint shows as **pending** until its next poll, where it re-applies
  the same policies once and acknowledges the new hash.
