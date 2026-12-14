# Policy hashing

Code: `public.policy_content()` and `public.policy_content_hash()` in migration
0059, and the JS mirror `manager/server/src/lib/policyHash.js`.

There are three separate identifiers. They are never interchangeable:

| Name | Scope | Where | Changes when |
|---|---|---|---|
| **Policy version** | one policy | `policies.version` | a save changes the behaviour content or the name |
| **Policy content hash** | one policy | `policies.content_hash` (64 hex) | the behaviour content changes, and only then |
| **Effective-set hash** | one endpoint's resolved set | `resolved_hash` in `GET /api/agents/policy` and its ack; `policy_acknowledgments.applied_hash` | the set of winning policies, or the content of one of them, changes |

Event columns named `policy_hash` (USB, Bluetooth, print and others) hold the
**effective-set** hash, as they did before this work. The new
`policy_content_hash` event column (0060) holds the content hash of the single
policy a decision was made under.

## Content hash

- **Covered:**
  - `id`, `type`, `enabled`, `target_type`, `target_id`, `excluded_group_id`, `extensions`;
  - every per-type config: `discovery_config`, `phishing_config`, `clipboard_config`,
    `print_config`, `usb_config`, `bluetooth_config`, `browser_upload_config`,
    `network_config`, `screenshot_config`, `user_activity_config`.
- **Excluded** (no effect on enforcement): `name`, `created_at`, `updated_at`,
  `created_by`, `updated_by`, `change_note`, `version`, and the hash itself. A
  rename is a new version with the same hash.
- **Input:** the UTF-8 bytes of `'aegis.policy.content.v1\n' || policy_content(p)::text`.
  The prefix separates this hash domain from every other SHA-256 in the system
  and names the format version.
- **Canonical form:** the PostgreSQL `jsonb` text output.
  - Object keys are sorted (shorter first, then bytewise), duplicate keys are
    dropped, and the separators are fixed `", "` and `": "`.
  - The key order sent by a client therefore cannot change the hash.
  - Arrays keep their order. Reordering a list is a change, which is the
    conservative choice because some lists are evaluated in order.
  - Missing configs are `null`.
- **Computed by the database** in the BEFORE trigger. A client cannot set or
  forge it (tested).
- `sha256()` is built in (PostgreSQL 11+). No extension is needed.

### JS mirror

`canonicalJsonb()` reproduces the `jsonb` text exactly: key ordering, string
escaping (`\" \\ \b \f \n \r \t`, other control characters as `\u00xx`, and
everything else literal, including non-ASCII), and number and array formatting.

The tests check it two ways:

- against `$1::jsonb::text` for edge-case samples;
- `policyContentHash(row)` against `content_hash` for every policy in the test
  database, including nested configs and non-ASCII text.

The manager uses the database value when a row has one (`contentHashOf`) and
falls back to the mirror only for a row without `content_hash`, meaning a
database without 0059.

## Effective-set hash (v2)

`sha256('aegis.policy.set.v2\n' || canonical [{type, id, content_hash}...])`,
sorted by type and then id. It does not depend on order, and an empty set has
a fixed hash.

v1 (before 0059) hashed `{id, type, enabled, updated_at}`. Under v1 a no-op
save (which bumps `updated_at`) forced every endpoint to re-apply and showed
them all as "pending". Under v2 it does not (tested end to end).

The response now carries `hash_version: 2`. Agents compare the hash as an
opaque string, so the switch costs each agent one re-apply and acknowledgement.

## Agent side

Each policy item in `GET /api/agents/policy` now carries `version` and
`content_hash`. They are parsed into `PolicyItem.Version` and
`PolicyItem.ContentHash` (both optional: an older manager omits them). The
agent does not recompute the hash; it reports it as decision provenance (see
`CENTRAL_POLICY_EVALUATOR.md`). A malformed hash or a version below 1 is
ignored rather than reported.
