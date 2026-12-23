# Policy engine: test results

Run on 2026-12-14 on the development workstation. Tests ran serially (Node
`--test-concurrency=1`, `dotnet test -m:1`); free memory was checked before
and after each run (about 1.1–2.0 GB free throughout). Synthetic data only.
Nothing was deployed, no hosted migration was applied, and the installed agent
was not touched.

## New tests

| Suite | Tests | Result |
|---|---|---|
| `manager/server/test/policyVersioning.test.js` | 20 | 20 pass |
| `usbSecurity.test.js`: decision provenance (0060) | 1 added | pass |
| `bluetoothSecurity.test.js`: decision provenance (0060) | 1 added | pass |
| `printSecurity.test.js`: decision provenance (0060); agent/server field contract updated for the provenance keys | 1 added, 1 updated | pass |
| `EndpointDlp.Agent.Tests/PolicyEvaluationTests.cs` | 19 (service 6, USB pilot 6, Bluetooth 3, Print 4) | 19 pass |

### What `policyVersioning.test.js` covers

It runs against PGlite with every migration applied, plus the real
`policies.js` and `agents.js` routers.

- **Backfill:** a baseline row for a pre-existing policy, and re-applying 0059
  changes nothing.
- **Version numbering:** sequential versions; a no-op save creates no version;
  a rename creates a version with the same hash.
- **Tamper resistance:**
  - the hash and the version cannot be forged by a client;
  - `policy_versions` is append-only for everyone (UPDATE, DELETE and TRUNCATE
    are refused), and the unique key holds.
- **Delete:** deletion keeps history and adds a tombstone.
- **USB scenario:** v1 log, v2 block, v3 block with an exception, rollback to
  v1 gives v4 equal to v1, and v1–v3 are untouched. Rolling back to the
  current version and to a missing version are both refused.
- **Access control:**
  - signed-in roles can read history, but cannot write it or call
    `policy_rollback` (RLS and grants);
  - rollback: read_only and auditor get 403, an admin without MFA gets 403;
  - bad, missing and current versions give 400, 404 and 409.
- **Hash parity:** the JS mirror equals the database hash for every row, and
  the serializer reproduces `jsonb` text exactly for escaping, control
  characters, non-ASCII, nesting and key order.
- **Hash properties:**
  - key order, timestamps and name do not change the hash; every behaviour
    field does;
  - the effective-set hash is order-independent and follows content, not
    timestamps.
- **API:**
  - create, update and no-op;
  - list, one version, compare;
  - author e-mail hidden from read_only;
  - rollback by super_admin, with the history, audit row and agent download
    (new `version`, `content_hash`, `hash_version: 2`, changed `resolved_hash`);
  - a timestamp-only save leaves `resolved_hash` unchanged;
  - a version whose group was deleted is refused with 422 and nothing changes;
  - a deleted policy's history stays readable, and rollback gives 404;
  - the `resolved_hash` on the wire equals the resolver run over the database rows.

## Existing suites (regression)

| Suite | Result |
|---|---|
| Manager, all 87 test files, run in two serial halves | 1653 tests: **1652 pass, 1 fail** (see below) |
| Agent `EndpointDlp.Agent.Tests`, full suite | **1556 / 1556 pass** |
| Agent build (`EndpointDlp.Agent.csproj`) | 0 warnings, 0 errors |
| Frontend `oxlint src` | 0 errors; 1 pre-existing warning (`hooks/useAuth.jsx`, only-export-components) |
| Frontend `vite build` | success |

**The one manager failure** was `uebaRoutes.test.js` › "responses carry no
paths, file names, masked values or URLs", in the second half's batch run.
The same file then passed on four separate runs (18/18 each). The test checks
that the substring `4111` is absent from a response that contains random
UUIDs, so it can fail by chance. Neither the UEBA route nor that test is
touched by this work. Recorded as a pre-existing intermittent failure, not
fixed here (out of scope).

## Not verified

- A live agent against a manager with 0059 and 0060: the installed service was
  not restarted or replaced. Provenance on real USB, Bluetooth and print events
  is covered by unit and integration tests only.
- Hosted Supabase: the migrations were not applied. The v1-to-v2 hash switch
  (every endpoint "pending" until its next poll) is reasoned from the code, not
  observed.
- The console dialog: built and linted, but not exercised in a browser (no
  interactive UI tests on this workstation without asking).
