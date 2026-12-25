# Endpoint DLP

> **Linux endpoints:** an Ubuntu agent and a Linux-hosted manager are described in
> [docs/LINUX_AGENT_INSTALLATION.md](docs/LINUX_AGENT_INSTALLATION.md) and
> [docs/LINUX_MODULE_SUPPORT_MATRIX.md](docs/LINUX_MODULE_SUPPORT_MATRIX.md). The rest of this file is about Windows.

Started as "Milestone 1: Agent Registration" -- a Windows agent securely
registers with a central Manager and shows up (live) in an admin console.
Since then: endpoint management (add/remove/rename/group/search via
enrollment codes), admin authentication (Supabase Auth, roles, MFA, login
history), a policy pipeline (admins define policies in the console, the
agent polls for and locally caches the ones that apply to it, the console
shows per-endpoint sync status), the project's first real DLP control
(`block_usb_storage` actually disables USB mass storage on the endpoint, not
just logs what it would do -- see "Policies" below), file activity
monitoring (the agent watches Desktop/Downloads/Documents, mapped network
drives, and USB drives for file create/delete/rename/modify/move activity
and reports it to the console -- visibility/detection only, nothing it sees
is blocked), **file-copy blocking by extension** (`block_file_copy`) plus
**policy exceptions** ("block everyone except IT"), **print security**
(`monitor_printing` / `block_sensitive_printing`, plus legacy
`block_printing`), incident management + alert center, and
now **admin audit logging** (every admin console write -- who, when, what
changed, old/new values, IP -- see "Audit logs" below). Read both of these
carefully:
`block_file_copy` and `block_printing` are **reactive detect-and-
delete/pause, not real-time prevention** -- see "block_file_copy: file copy
blocking by extension" and "Print security" below before assuming
otherwise. Clipboard monitoring and best-effort keyboard-paste blocking
are in section 14. Browser uploads are detected, hashed, classified and
evaluated (section 8); with a policy set to `enforcement: extension` and the
managed Aegis-DLP extension installed, Chrome and Edge uploads through file
inputs, drag and drop and paste are blocked before the page receives the
file (Phase 2) -- other upload paths and browsers are not covered. Every
other enforcement channel (network shares, etc.), sensitive data discovery
(reading/
classifying file *contents*, distinct from the file *metadata* this and the
file-activity milestone log), and reports all come in later milestones.

## Architecture

```
 Agent (C#/.NET Worker Service)
    |  HTTPS, only ever talks to the Express API (API token, not Supabase Auth)
    v
 Manager backend (Express)  --service role key-->  Supabase (Postgres + Auth)
    ^                                                   ^
    | Supabase Auth JWT (Bearer)                        | Auth session + RLS (role/MFA-aware) + Realtime
    |                                                    |
 Manager frontend (React) ------------------------------
```

- The **agent never holds a Supabase key**. It only knows the Manager's
  base URL and, after registering, its own bearer token. Agent-facing
  routes (`/api/agents/register`, `/api/agents/heartbeat`) authenticate via
  that token, not Supabase Auth, and are unaffected by anything below.
- The **Express server** holds the Supabase **service role key** (full
  read/write, bypasses Row Level Security) and is the only thing allowed to
  write to the database. It also verifies the admin console's Supabase Auth
  JWTs (delegated to Supabase itself via `supabase.auth.getUser()`, since
  projects can sign tokens with either a legacy HS256 secret or newer
  asymmetric keys and this works for both) and enforces role/MFA checks on
  every admin-facing write route.
- The **React frontend** holds the Supabase **anon key** and talks to
  Supabase directly for reads. Since this milestone, reads require a signed-
  in session -- Row Level Security checks both the caller's role (via a
  `profiles` table) and, for `admin`/`super_admin`, that the session
  actually completed an MFA challenge (`aal2`). It also subscribes to
  Realtime changes so tables update live, without polling.

Key tables: `endpoints`/`endpoint_groups` (readable by any authenticated
role), `endpoint_secrets`/`enrollment_codes` (service-role only, never
exposed to anon/authenticated), `profiles` (app-level role per user, one row
per signup), `login_history` (written by the server only, readable by
`admin`/`auditor`/`super_admin`), `audit_logs` (written by the server only
when an admin console write happens, readable by
`admin`/`auditor`/`super_admin` -- see "Audit logs" below),
`policies`/`policy_acknowledgments`
(readable by any authenticated role; `policies` writes are admin/super_admin
only via Express, `policy_acknowledgments` writes only ever come from the
agent's own token-authenticated ack call), `file_events` (readable by any
authenticated role; writes only ever come from the agent's own
token-authenticated batch upload call -- see "File activity monitoring"
below), `print_events` (readable by any authenticated role; writes only
ever come from the agent's own token-authenticated batch upload call -- see
"Print security" below).

## 1. Create the Supabase project and run the migrations

1. Create a new project at [supabase.com](https://supabase.com).
2. In the Supabase dashboard, open **SQL Editor** and run each file in
   `manager/supabase/migrations/` **in order** (`0001_init.sql` through
   `0048_ueba_persistent_anomalies.sql` as of this milestone -- there is no `0021`;
   run every file that exists, in order; the audit-log, notification, phishing,
   clipboard, print/USB/Bluetooth/browser-upload/network security and UEBA
   (event foundation `0044`, baselines `0045`/`0046`, anomaly results `0047`,
   persistent anomalies `0048`) migrations are all part of that sequence, and each one
   builds on the last, so skipping ahead will fail).
   (Or, if you use the [Supabase CLI](https://supabase.com/docs/guides/cli):
   `supabase link` then `supabase db push` from `manager/supabase`.)
3. In **Project Settings -> API**, note down:
   - **Project URL**
   - **anon / public key**
   - **service_role key** (click "Reveal") -- keep this one secret.
   (No JWT secret needed -- the server verifies admin console sessions via
   `supabase.auth.getUser()`, which works regardless of whether the project
   signs tokens with a legacy shared secret or newer asymmetric keys.)
4. In **Project Settings -> API -> Realtime**, confirm the `endpoints`,
   `endpoint_groups`, and `policies` tables are enabled for replication (the
   migrations already run `alter publication supabase_realtime add table
   ...`, so this should already be on).
5. **Enable email/password auth** (not scriptable via SQL migration --
   manual dashboard steps):
   - **Authentication -> Providers -> Email**: confirm it's enabled (on by
     default for new projects).
   - **Authentication -> Providers -> Email -> "Confirm email"**: for a
     small internal admin console, disabling this is simplest (signups are
     usable immediately instead of waiting on a confirmation email). Leave
     it on if you want confirmation enforced.
   - **Authentication -> URL Configuration**: set **Site URL** to your
     frontend's URL (`http://localhost:5173` for local dev). This is where
     password-reset emails link back to.
   - MFA (TOTP) itself needs no dashboard toggle -- it's available by
     default via the `auth.mfa` client APIs the frontend uses.

## 2. Env vars -- which key goes where

| Key | Where | Exposed to browser? |
|---|---|---|
| `SUPABASE_URL` | `manager/server/.env` | No |
| `SUPABASE_SERVICE_ROLE_KEY` | `manager/server/.env` | **No, never** |
| `AGENT_UPDATE_SIGNING_PRIVATE_KEY` | `manager/server/.env` | **No, never** |
| `VITE_SUPABASE_URL` | `manager/frontend/.env` | Yes (safe -- just a URL) |
| `VITE_SUPABASE_ANON_KEY` | `manager/frontend/.env` | Yes (safe -- RLS restricts access by session role/MFA) |
| `VITE_API_URL` | `manager/frontend/.env` | Yes (safe -- just a URL) |

The agent holds neither key -- only `Agent:ManagerBaseUrl` and
`Agent:EnrollmentCode` (see the agent section below), plus, as of section
11, `Agent:UpdatePublicKeyPem` (safe to bake in -- it's a public key, not
a secret).

`AGENT_UPDATE_SIGNING_PRIVATE_KEY` isn't a Supabase key -- it's generated
locally, once per deployment, not per team member. See section 11 for how.

Optional, server-only (`manager/server/.env`): `UEBA_SYNC_ENABLED` (default
`false`; set `true` only after applying migration `0044`),
`UEBA_SYNC_INTERVAL_SECONDS` (default 60) and `UEBA_BACKFILL_DAYS` (default
30). See section 15. UEBA baselines (section 16) add
`UEBA_BASELINE_REFRESH_ENABLED` (default `false`; apply migrations `0045`
and `0046` first) and optional tuning variables listed in `manager/server/.env.example`.

## 3. Run the manager locally

### Backend (Express)

```bash
cd manager/server
cp .env.example .env    # fill in SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY
npm install
npm run dev              # or: npm start
```

Runs on `http://localhost:4000` by default (`PORT` in `.env`). Endpoints:

- `POST /api/agents/register` -- agent calls once on first startup. **Now
  requires `enrollment_code`** (see "Breaking change" below).
- `POST /api/agents/heartbeat` -- agent calls every 30s with `Authorization: Bearer <token>`.
- `GET /api/agents/policy` -- agent calls on its own poll interval (every
  60s by default) with `Authorization: Bearer <token>`. Returns the
  *resolved* policy set for the calling endpoint: one effective policy per
  `type`, after applying "most specific target wins" (device beats group
  beats all; ties break on most recently updated) -- see "Policies" below.
- `POST /api/agents/policy/ack` -- agent calls after a changed policy set
  has been **successfully enforced** (not merely fetched -- see "USB
  storage enforcement" below), with `Authorization: Bearer <token>`.
  Records `policy_acknowledgments` rows the console uses for sync-status.
  Rejects (`409`) any `policy_ids` entry that isn't currently the effective
  (resolution-winning) policy for that endpoint -- acking an overridden
  policy would make sync-status lie about what's actually in effect.
- `GET /api/endpoints` -- debug/passthrough list (the frontend normally
  reads Supabase directly instead).
- `GET /api/endpoints/sync-status` -- per-endpoint overall policy sync
  status (`synced` / `pending` / `never_synced` / `no_policies`), used for
  the Endpoints page's "Policy Sync" column.
- `POST /api/enrollment-codes` -- admin console generates a single-use,
  24h-expiry code (`{ code, expires_at }`) for the "Add computer" flow.
- `PATCH /api/endpoints/:id` -- admin rename (`display_name`) and/or
  regroup (`group_id`).
- `DELETE /api/endpoints/:id` -- admin removes an endpoint; its secret is
  deleted too, so the next heartbeat with the old token gets a 401.
- `POST /api/groups`, `PATCH /api/groups/:id`, `DELETE /api/groups/:id` --
  group CRUD (deleting a group un-groups its endpoints, doesn't delete them).
- `POST /api/auth/login-history` -- frontend calls this right after a
  successful sign-in; records the caller's own login (identity comes from
  their verified JWT, not the request body).
- `GET /api/auth/login-history` -- paginated login history. `admin`,
  `auditor`, `super_admin` only.
- `GET /api/audit-logs` -- paginated (`page`/`pageSize`) audit trail of
  admin console writes, filterable by actor (partial email match), action,
  and date range on `created_at`. Each entry carries `old_value`/`new_value`
  jsonb snapshots for the diff view. `admin`, `auditor`, `super_admin`
  only -- see "Audit logs" below. Every write route below records its
  action here automatically.
- `GET /api/users` -- list all users with their role. `super_admin` only.
- `PATCH /api/users/:id/role` -- change a user's role. `super_admin` only;
  you can't change your own role (avoids a lone super_admin locking
  themselves out).
- `GET /api/policies`, `POST /api/policies`, `PATCH /api/policies/:id`,
  `DELETE /api/policies/:id` -- policy CRUD. Any authenticated role can
  read (the frontend normally reads Supabase directly with realtime
  instead, like endpoints/groups); `admin`/`super_admin` only to write.
  `type` is `block_usb_storage`, `block_file_copy`, or `block_printing`;
  `block_file_copy` requires `extensions` (non-empty array) in the same
  request that sets it. `block_printing` needs no type-specific fields;
  `monitor_printing` / `block_sensitive_printing` accept an optional
  `print_config` (printer / user / destination rules, detectors,
  thresholds, actions -- see "Print security" below). `excluded_group_id` is accepted for any type
  -- see "Policy exceptions" below.
- `GET /api/policies/:id/sync-status` -- per-endpoint status for one
  policy's own target set: `synced`, `pending`, `never_synced`,
  `overridden` (a more specific policy of the same type wins at that
  endpoint, so this one isn't actually in effect there), or `excluded`
  (this endpoint is in the policy's excluded group).
- `POST /api/agents/file-events` -- agent-facing, `Authorization: Bearer
  <token>`. Accepts a **batch** (`{ events: [...] }`, up to 1000 per call)
  of file activity events and bulk-inserts them into `file_events`. The
  agent buffers locally and calls this periodically, not once per file
  event -- see "File activity monitoring" below.
- `GET /api/file-events` -- admin console-facing, paginated
  (`page`/`pageSize`, max 200/page) and filterable (`endpoint_id`,
  `event_type`, `location_type`, `from`/`to` on `occurred_at`). Any
  authenticated role can read (`read_only`+, same as policies). Embeds each
  row's endpoint hostname/display name/logged-in-user via a PostgREST
  join, since `file_events` itself only stores `endpoint_id`.
- `POST /api/agents/print-events` -- agent-facing, `Authorization: Bearer
  <token>`. Accepts a **batch** (`{ events: [...] }`, up to 1000 per call)
  of print job events (allowed, blocked or attempted) and stores them in
  `print_events` -- idempotently by `event_id` for current agents, as
  before for older agents' events. Same buffer-locally-and-flush-
  periodically shape as `POST /api/agents/file-events` -- see "Print
  security" below.
- `GET /api/print-events` -- console, any authenticated role. Paginated
  print jobs, filterable by endpoint, outcome, verdict, destination and
  date.
- `GET /api/ueba/events`, `GET /api/ueba/events/:userId`,
  `GET /api/ueba/activity/:userId` -- read-only UEBA-Lite event and activity
  queries. `admin`/`auditor`/`super_admin` only (MFA for admin roles). See
  section 15.
- `POST /api/ueba/baselines/:userId`, `POST /api/ueba/baselines/:userId/recalculate`,
  `GET /api/ueba/baselines/:userId`, `GET /api/ueba/baselines/:userId/statistics`
  -- UEBA-Lite user baselines. Reads: `admin`/`auditor`/`super_admin`; writes:
  `admin`/`super_admin` (MFA for admin roles). See section 16.
- `GET /health` -- basic liveness check.

All routes above except the agent-facing ones and `/health` require
`Authorization: Bearer <supabase-access-token>`, and most also require a
minimum role -- see "Roles and permissions" below. `admin`/`super_admin`
additionally need an MFA-verified session (`aal2`) for **every** request,
not just writes.

### Breaking change: `POST /api/agents/register` requires an enrollment code

Milestone 1 let an agent self-generate a `device_guid` and register itself
unsolicited -- nothing proved it was an authorized device. As of this
milestone, the manager console's **"Add computer"** button must generate a
single-use, time-limited enrollment code first, and `POST /api/agents/register`
rejects any request that's missing `enrollment_code`, or whose code is
invalid, expired, or already used (`401`, with a clear `error` message for
each case). Existing milestone-1 agents predating this change will fail to
(re-)register until reinstalled with a valid code.

A background sweep (every `OFFLINE_SWEEP_INTERVAL_SECONDS`, default 30s)
flips any endpoint with no heartbeat in `HEARTBEAT_TIMEOUT_SECONDS` (default
90s) to `offline`.

### Frontend (React + Vite)

```bash
cd manager/frontend
cp .env.example .env    # fill in VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY
npm install
npm run dev
```

Opens on `http://localhost:5173`. You'll land on a sign-in/sign-up screen --
see the next section to get your first user.

## 4. Bootstrap the first super_admin, roles, and MFA

Every new signup gets a `profiles` row defaulting to the `read_only` role
(via an `after insert on auth.users` trigger -- see migration
`0005_user_management.sql`). There's no admin-creation endpoint on purpose:
you sign up normally like anyone else, then **promote that one account by
hand**, once, directly in SQL:

```sql
update public.profiles set role = 'super_admin' where email = 'you@example.com';
```

Run that in the Supabase dashboard's **SQL Editor**. After that, use the
console's **Users** page (super_admin only) to promote/demote everyone
else via the role dropdown -- no more manual SQL needed.

### Roles and permissions

| Role | Read endpoints/groups | Write endpoints/groups, generate enrollment codes | View login history | View audit log | Manage user roles | MFA required |
|---|---|---|---|---|---|---|
| `read_only` | Yes | No | No | No | No | No |
| `auditor` | Yes | No | Yes | Yes | No | No |
| `admin` | Yes | Yes | Yes | Yes | No | **Yes** |
| `super_admin` | Yes | Yes | Yes | Yes | Yes | **Yes** |

(The **File Activity** page follows the same "any authenticated role can
read" rule as `Read endpoints/groups` above -- not broken out as its own
column since it's identical for every role.)

`admin` and `super_admin` are mandatory-MFA roles: until that account has a
verified TOTP factor, the console shows nothing but a forced "set up MFA"
screen (`MfaSettingsPage` with `mandatory`), and the Express middleware
independently rejects any of their requests unless the session's `aal`
claim is `aal2` (i.e. actually completed a TOTP challenge this session) --
so this isn't just a UI gate, it's enforced at the API and RLS layers too.
`read_only`/`auditor` can optionally enable MFA from the **Security** page,
but it's never required for them.

### MFA (TOTP)

Enrollment: **Security** page -> "Set up MFA" -> scan the QR code with an
authenticator app (Google Authenticator, 1Password, etc.) -> enter the
6-digit code to confirm. From then on, signing in prompts for a code right
after the password step. `read_only`/`auditor` can disable it again from
the same page; `admin`/`super_admin` can't remove their only factor (it's
mandatory for those roles).

## 5. Policies

The **Policies** page (any authenticated role can view it; create/edit/
delete controls are hidden for `auditor`/`read_only`, same gating pattern as
the rest of the console) is where you create a policy:

1. **New policy** -> give it a name, pick a **type** (`block_usb_storage`,
   `block_file_copy`, or `block_printing` -- more types arrive one per
   future milestone, each adding real enforcement for one channel), toggle
   **Enabled**, and pick a **target**:
   - **All endpoints** -- applies everywhere.
   - **Specific endpoint** -- picked from the same endpoint dropdown used
     elsewhere in the console.
   - **Group** -- picked from the same group dropdown.
   - For `block_file_copy`: also enter the **blocked extensions** (a chip/tag
     input -- type `pdf`, press Enter, repeat).
   - For `block_printing`: no extra fields for this version -- just name,
     enabled, target, and optionally an exclude group.
   - For `monitor_clipboard` / `block_sensitive_clipboard`: no extra fields
     -- see section 14; they find PII only through an enabled
     `pii_discovery` policy and URLs only with `detect_phishing_url`.
     `detect_screen_text` is not offered: OCR isn't implemented yet.
   - Optionally pick an **exclude group** -- see "Policy exceptions" below.
     Available for every policy type, not just `block_file_copy`.
2. Save. Every endpoint matching that target picks it up on its next policy
   poll (every 60s by default).

### How targeting/precedence works

An endpoint can match more than one policy of the same `type` at once (e.g.
an "All endpoints" `block_usb_storage` policy *and* a group-targeted one for
a group that endpoint belongs to). The manager resolves this server-side,
per type, before the agent ever sees it -- **most specific target wins**:
device-targeted beats group-targeted beats all-targeted; if two policies
tie on specificity (e.g. two "All endpoints" policies of the same type),
the most recently updated one wins. `GET /api/agents/policy` only ever
returns this resolved, de-duplicated set (one policy per type) -- the agent
never has to do its own conflict resolution. This resolution logic lives in
`manager/server/src/lib/policyResolver.js`.

### Policy exceptions ("block everyone except IT")

Any policy, of any type, can optionally set an **excluded group**
(`excluded_group_id`, migration `0008_file_copy_policy.sql`) -- an endpoint
in that group is skipped by the policy no matter how it matches
`target_type`/`target_id`. This is what "All endpoints, `block_file_copy`,
except IT" means in practice: target = All endpoints, excluded group = IT.

How it composes with targeting/precedence: exclusion is folded *into*
winner selection, not applied afterward to whichever policy the tie-break
already happened to pick. Concretely, `resolveEffectivePolicies` groups
each type's matching candidates by specificity tier (device > group > all)
same as before, but at each tier -- starting from the most specific --
candidates that exclude the endpoint's group are filtered out *before* the
most-recently-updated tie-break runs among what's left. Only if filtering
removes *every* candidate at a tier does resolution fall through to the
next, less specific tier and repeat. If every candidate at every tier
excludes the endpoint, the endpoint correctly gets no effective policy of
that type at all -- a legitimate "fully excluded" outcome, not a
resolution gap.

This matters because of a tie-break trap the naive version fell into: with
two "All endpoints" `block_file_copy` policies, one excluding IT and one
not, if the excluding one happened to be updated more recently, the naive
"resolve first, check exclusion on the winner only" approach let it win the
tie-break and then withhold the whole type from IT -- even though the
non-excluding sibling, at the exact same specificity, would otherwise have
applied. The corrected algorithm considers exclusion before tie-breaking
within a tier, so the non-excluding sibling wins in that scenario, exactly
as "except IT" is supposed to mean. See `resolveWinnerForType` in
`manager/server/src/lib/policyResolver.js` (and its test coverage in
`manager/server/test/policyResolver.test.js`) for the full logic.

The **Policies** page's per-policy sync-status view reflects this with its
own `excluded` status, distinct from `overridden` (a more specific -- or
equally-specific-but-not-excluded -- policy won instead) -- `excluded`
means every applicable candidate at every specificity tier excluded this
endpoint, so it was never a candidate to sync this policy in the first
place, and it's not counted against the "N/M endpoints synced" total
either.

### USB storage enforcement (`block_usb_storage`)

This is the first policy type with **real enforcement** behind it (everything
above -- targeting, resolution, sync status -- was already real; only the
"apply" step used to be a log line). Implementation:
`agent/Services/IUsbEnforcer.cs` (the abstraction; future channels --
clipboard, printing, etc. -- get their own implementation of the same
shape) and `agent/Services/WindowsUsbStorageEnforcer.cs` (the mechanism).

**Mechanism chosen: toggling the USBSTOR driver's registry `Start` value**
(`HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR\Start`, `4` = disabled,
`3` = demand-start/Windows' own default), the same approach documented in
Microsoft's own USB-storage-disabling guidance and used by most endpoint
tools that predate Group Policy's device-installation-restriction feature.
It was chosen over the alternative (active device-installation-restriction
policy + device-class management) for being simpler and far better
documented -- lower risk of a subtle scoping mistake for a first
enforcement milestone. Two layers:

1. **Registry write (authoritative)** -- what `Block()`/`Unblock()` actually
   succeed or fail on. Read by the OS at every device arrival *and* at
   boot, so a block survives a reboot on its own with no agent action
   needed -- though the agent still explicitly re-applies it on every
   service start anyway (see "startup reconciliation" below), as
   defense-in-depth against drift, not because the registry value would
   otherwise be lost.
   **Limitation**: this layer alone only ever affects *future* device
   arrivals -- the driver only (re)consults its `Start` value when a
   device is (re)enumerated, so a USB drive already plugged in and already
   working when a block is applied keeps working until it's unplugged and
   replugged.
2. **Best-effort live device-instance disable** -- closes the gap above.
   Uses `CM_Disable_DevNode`/`CM_Enable_DevNode` (the same Win32 calls
   Device Manager's "Disable device" button uses) against every
   currently-connected device instance enumerated under `USBSTOR`, so a
   drive already plugged in gets disabled immediately too, not just on
   replug. This layer is opportunistic: if it fails for some reason, the
   registry-level block above still holds for every future insertion --
   `Block()` only reports failure if the registry write itself fails (e.g.
   a permissions problem), never because this best-effort layer couldn't
   reach a specific already-connected device.

**Startup reconciliation**: on every service start, `PolicyWorker` reloads
the last cached policy (`%ProgramData%\EndpointDLP\policy.json`) and
immediately re-applies it via `IUsbEnforcer`, before the first poll --
this is what makes a block (or unblock) survive a reboot/service restart,
not just a live policy change.

**Failure handling**: if `Block()`/`Unblock()` reports failure (the
registry write itself failed -- e.g. a permissions problem), the agent
logs it clearly at `Error` level and does **not** save the new policy as
applied or ack it to the manager. The unchanged `resolved_hash` means the
very next poll cycle retries automatically; sync status correctly keeps
showing the endpoint as not synced the whole time, instead of the console
being told enforcement succeeded when it didn't.

**Uninstall**: `uninstall.ps1` unblocks USB storage (registry `Start` back
to `3`, plus re-enabling any device instances it had disabled) *before*
stopping and removing the service, and does this unconditionally -- even
if the service is already stopped/broken -- so a machine is never left
with USB storage disabled once nothing is managing it anymore.

### `block_file_copy`: file copy blocking by extension

**Read this before enabling it: this does NOT prevent a file copy.** It is
**reactive detect-and-delete**, not real-time prevention. True prevention
of a file copy on Windows generally requires a kernel-mode filesystem
minifilter driver (code-signing/WHQL requirements, materially higher
complexity and stability risk) -- that is explicitly **not** what this
milestone builds. Instead:

1. While a `block_file_copy` policy is enabled and effective for an
   endpoint, the agent watches every currently-mounted (and subsequently
   mounted) USB/removable drive for newly-created files, reusing the same
   drive-attach detection built for file activity monitoring
   (`agent/Services/RemovableDriveDetector.cs`, polling-based -- up to
   ~5s latency to start watching a drive that was just plugged in).
2. The instant a file lands (or is renamed into) a matching extension, the
   agent deletes it and logs the outcome.
3. **There is a real window between the file landing on disk and the agent
   deleting it.** A very fast or very small copy can complete in full
   before the agent reacts. This is a real, useful control -- most file
   copies aren't instantaneous, and this catches them -- but it is not a
   guarantee, and nothing in this repo should ever describe it as one.

Implementation: `agent/Services/IFileCopyEnforcer.cs` (the abstraction --
its doc comment carries this same warning, read it before wiring anything
new to it) and `agent/Services/WindowsFileCopyEnforcer.cs` (the mechanism:
one `FileSystemWatcher` per mounted removable drive, watching for
`Created`/`Renamed` events matching the policy's blocked extensions, with a
brief retry-on-`IOException` loop for the common case where the copying
process still has the file open when the delete is first attempted).

**Extensions**: entered in the console without the dot or wildcard baggage
(`pdf`, not `*.pdf` or `.PDF`) -- normalized server-side (lowercase, no
leading `.`/`*`) regardless of what's typed, and stored that way on the
policy row (`policies.extensions`, migration `0008_file_copy_policy.sql`).
Same convention `file_events.extension` already uses (migration `0007`),
so the agent compares a newly-arrived file's extension against the blocked
list with a plain case-insensitive string match.

**Scope**: USB/removable drives only, matching the destination this
milestone's detection infrastructure actually covers. Network shares,
cloud upload folders, email attachments, and browser uploads are **not**
watched by this policy type -- those are separate future enforcement
channels.

**No persistent system state**: unlike `block_usb_storage`'s USBSTOR
registry change, `block_file_copy` never touches anything outside this
service's own process memory -- there's no registry key to restore and
nothing for `uninstall.ps1` to reverse. The moment the agent service stops
(crash, `Stop-Service`, uninstall), blocking simply stops; a reboot or
service restart with the policy still enabled and effective picks it back
up via the same startup reconciliation `block_usb_storage` uses.

**Failure handling**: same principle as `block_usb_storage` -- `Block()`
only reports failure if it was handed zero usable extensions (shouldn't
happen; Express requires at least one). A watcher that fails to attach to
one drive, or a delete that fails on one specific file, is logged at
`Error`/`Warning` level and retried on the next reconcile cycle or file
event respectively, but does **not** flip the overall enforcement result to
failure -- the watcher for every *other* drive, and the block as a whole,
is still correctly running. This means sync status can show "Synced" for a
policy where one specific file on one specific drive briefly slipped
through; that's expected given the reactive design, not a sync-status bug.

### USB device security (`monitor_usb_devices`, `block_usb_devices`)

Full documentation: [`docs/usb-security.md`](docs/usb-security.md).

* `monitor_usb_devices` inventories every USB device from Windows' device
  records -- vendor/product id, revision, serial (sent only as a hash plus its
  last 4 characters), class per interface, composite/hub structure, storage
  driver (USBSTOR vs UASPStor) -- and logs connect / remove / changes. It never
  disables anything.
* `block_usb_devices` disables matching devices **per device or interface**
  (`CM_Disable_DevNode`), from device rules (vendor, vendor:product,
  vendor:product + serial, one device key) and class rules. Block device rules
  beat allow device rules, which beat class blocks. Keyboards, mice and other
  HID, hubs, Bluetooth radios and the Windows disk are never disabled; a
  multi-function device loses only the blocked interface.
* `block_usb_storage` above is unchanged and still blocks every
  USBSTOR-backed drive before it mounts -- but **not UASP drives**; device
  events report those as `legacy_not_covered`.
* Limits: per-device disabling happens after the device arrives, so a drive
  can be readable for a moment; charging after disabling is not guaranteed;
  USB descriptors are not read; disabling needs the agent service
  (LocalSystem). Migration `0039_usb_security.sql`; console: Policies (USB
  device security) and the USB Devices page.

### Bluetooth device security (`monitor_bluetooth_devices`, `block_bluetooth_devices`)

Full documentation: [`docs/bluetooth-security.md`](docs/bluetooth-security.md).

* `monitor_bluetooth_devices` keeps an inventory of paired Bluetooth devices
  (Classic and Low Energy) from the Windows device tree and the Bluetooth
  API's local cache (no radio scanning): name, transport, Device ID vendor
  when reported (otherwise "unknown"), categories with their evidence (Class
  of Device, services), paired / connected state, and records discovered /
  paired / removed / connected / disconnected / policy events with a 0-100
  risk score. The Bluetooth address is never stored (a key and its last two
  bytes only). It never acts on a device.
* `block_bluetooth_devices` remediates a blocked device **after it pairs**:
  disables its device node (reversible, the default) or removes the pairing,
  and verifies the result. Keyboards, mice and other input devices are never
  remediated; devices without an address are never acted on.
* Not possible on Windows from a service, so not provided: intercepting or
  refusing a pairing request before pairing, and blocking one profile (e.g.
  file transfer) while keeping the rest of the device. LE connection state is
  reported as unknown.
* Migration `0040_bluetooth_security.sql`; console: Policies (Bluetooth
  security) and the Bluetooth Devices page.

### Network monitoring (`monitor_network`)

Full documentation: [`docs/network-monitoring.md`](docs/network-monitoring.md).

* Records TCP connections and UDP endpoints (IPv4 / IPv6) with their owning
  process, from the Windows connection tables (IP Helper, polled; no
  `netstat`) and, when the agent runs as LocalSystem, ETW connect / close
  events and DNS-client lookups. Connection lifecycle (seen, state changes,
  closed -- observed or inferred), listening ports, DNS name -> address.
* Explainable rules with rule ids and evidence (blocked IP / CIDR, blocked
  domain, threat-intel feed match, suspicious port, sensitive process, high
  connection rate, repeated failures), a deterministic 0-100 risk score whose
  factors add up, a 10-minute alert cooldown, and incidents for alerts.
* **Monitoring and alerting only**: it never blocks traffic or changes the
  firewall. **Metadata only**: no packets, payloads, byte counts, URLs or
  HTTPS contents; process paths only when the policy allows.
* Telemetry health per source (healthy / access denied / failed / ...). ETW
  (exact connect / close times, short-lived connections, DNS) needs the
  agent to run as LocalSystem; without it the module falls back to polling
  and reports `access_denied`. A failed ETW session is restarted with backoff.
* Validate an installed agent with `agent/tools/Verify-NetworkMonitoring.ps1`
  (elevated; local, harmless test traffic only).
* Migration `0043_network_monitoring.sql`; console: Policies (Network
  monitoring) and the Network Monitoring page.

### Webcam security (`monitor_webcam`)

Documentation: [`architecture`](docs/WEBCAM_INTEGRATION_ARCHITECTURE.md),
[`policy guide`](docs/WEBCAM_POLICY_GUIDE.md),
[`installation`](docs/WEBCAM_INSTALLATION_AND_CONFIGURATION.md).

* Reports a phone or a camera seen by the webcam. Off until a policy enables it.
* Two modes. **Log only** (the default) records detections and never covers the
  screen. **Blackout** also covers every monitor while the object is in view.
  It lasts at most `blackout_seconds` (30 by default) before a short pause.
  The user can always close it (Ctrl+Shift+R, Esc), and any overlay error
  leaves the screen visible, so it is a deterrent and not a guarantee.
* The image is analysed in memory in the signed-in user's session and
  discarded. No image, frame or video is stored or sent.
* Runs only for the active, unlocked console session.
* The fine-tuned model (phone and camera) is included. It is AGPL-3.0, see its
  [licence notice](WebcamPrivacy/LiveDemo/Model/fine-tuned/LICENSE-NOTICE.md).
* Tried live on one laptop only. Phones held at an angle and reaction speed
  still need testing ([open checks](docs/PHASE_3_FUTURE_WORK.md)).
* Migrations `0067_webcam_security.sql` and `0071_webcam_blackout_mode.sql`;
  console: Policies (Webcam security) and the Webcam Security page.

### Print security (`monitor_printing`, `block_sensitive_printing`, legacy `block_printing`)

Full documentation: [`docs/print-security.md`](docs/print-security.md).

**Read this before enabling blocking: this is not guaranteed prevention.**
The agent works through the Print Spooler API: it sees a job once it has
been spooled, pauses it, decides, then deletes or resumes it. A small or
fast job can start printing before the pause lands. A job is reported
`blocked` only when Windows confirms its deletion and it was never seen
printing; otherwise it is `attempted` with `possible_leakage = true`. No
print driver, port monitor or system hook is installed.

- `monitor_printing` -- logs every job (allowed and blocked): printer,
  destination (local / network / file / PDF / XPS / other virtual /
  unknown, with evidence), user and session, document title / pages /
  copies / size, inspection status, masked findings, risk and the decision
  the policy *would* make. Never pauses or deletes. Content inspection is
  off unless `print_config.inspect_content` is set.
- `block_sensitive_printing` -- per-job decisions from printer / user /
  destination rules, sensitive content and risk thresholds (precedence:
  block rules > sensitive content > allow rules > suspicious > not
  inspectable > default); blocked jobs are deleted. Inspects content by
  default. Without `monitor_printing` it reports only what it acts on.
- `block_printing` -- **unchanged legacy behavior**: every job is deleted
  and its content is never read. Existing deployments keep exactly this
  posture; it wins over the two types above.

Turning blocking off never turns monitoring off. Content is read only from
the spooler's own spool file for the job (XPS, EMF text, PDF and plain text
are supported; PCL/PostScript and image-only pages are reported as not
inspectable, never guessed), only on the endpoint, and never uploaded --
events carry masked findings only. Reading spool files needs the agent's
LocalSystem account. Windows does not report the submitting application or
the source file path, so neither is recorded or guessed.

Implementation: `agent/Services/PrintJobMonitor.cs` (detection lifecycle),
`PrintJobProcessor.cs` (per-job pipeline), `PrintSecurity.cs` (policy,
destination classification, evaluator, risk), `PrintContentInspector.cs`,
`PrintSensitiveDetector.cs`, `WindowsPrintSpooler.cs`; events flow through
the encrypted `PrintEventQueue` and `PrintEventUploader` to
`POST /api/agents/print-events` (idempotent on `event_id`), into
`print_events` (migrations 0012 + 0038), incidents/alerts, and the
console's **Print Activity** page (`GET /api/print-events`).

Log lines (`agent.log`):

```
[POLICY] monitor_printing = True, block_sensitive_printing = True, block_printing (legacy, blocks every job) = False; inspection True, 13 detector(s), ...
[PRINT] Job 8 on 'Microsoft Print to PDF' (pdf_virtual) by 'jdoe': block (blocked_printer, printer:microsoft print to pdf) -> blocked, enforcement succeeded; inspection inspected, verdict clean, risk 0 low.
```

Safe live test: use **Microsoft Print to PDF** on a test machine, never a
physical printer you depend on -- see `docs/print-security.md`.

### Sync status

Every resolved policy set has a `resolved_hash` (a hash over the effective
set). The agent only acks a policy set -- and only saves it as its local
"applied" cache -- **after real enforcement for it has actually succeeded**
(see "Failure handling" above); a failed enforcement action is never
reported as synced. The console compares the endpoint's most recent ack
hash against the *current* resolved hash for that endpoint to classify each
endpoint as:

- **Synced** -- last ack matches the current resolved policy set.
- **Pending** -- the endpoint has acked before, but something changed since
  (a policy was edited, or a new one now applies) and it hasn't re-synced
  yet.
- **Never synced** -- policies apply to this endpoint but it has never
  acked (agent not yet running/reachable, or still on its first poll
  cycle).
- **No policies** -- nothing currently targets this endpoint. Deliberately
  distinct from the other three: nothing is actually owed, so it's not
  "pending" or "never synced" anything.
- **Overridden** (policy-level sync-status view only) -- this specific
  policy isn't the one in effect at that endpoint because a more specific
  policy of the same type won instead.
- **Excluded** (policy-level sync-status view only) -- this endpoint is in
  the policy's excluded group (see "Policy exceptions" above); it was never
  a candidate to sync this policy at all, distinct from "overridden".

See it on the **Endpoints** page's "Policy Sync" column (overall status per
endpoint), or on the **Policies** page's "View sync status" per policy
(per-endpoint breakdown for that policy's own target set, e.g. "3/5
endpoints synced").

### Verifying USB storage enforcement is working

**Via agent logs** (`%ProgramData%\EndpointDLP\logs\agent.log`, or the
console window if running via `dotnet run`) -- every enforcement action is
logged, prefixed `[POLICY]`, including no-ops and failures, not just
"policy received":

```
[POLICY] block_usb_storage = True. USBSTOR driver Start value 3 -> 4. 1/1 currently-connected USB mass-storage device instance(s) disabled live.
[POLICY] block_usb_storage = False. USBSTOR driver Start value 4 -> 3. No USB mass-storage devices currently connected (nothing to enable).
```

On startup, before its first successful fetch, it logs that it's running
with a safe baseline (no restrictions). If it has a cached policy from a
previous run, it immediately reconciles (re-applies) that cached state on
startup too -- log line starts with "Reconciling USB enforcement with last
cached policy on startup" -- so a reboot or service restart doesn't
silently drop an active block. If a poll cycle fails (manager unreachable),
it logs a warning naming the `resolved_hash` it's still enforcing from
cache -- it never silently reverts to "no restrictions" just because the
manager is down. If enforcement itself fails, you'll see an `Error`-level
`[POLICY] Failed to apply block_usb_storage = ...` line with the reason
(e.g. a permissions problem writing the registry).

**Live, on a VM or test machine you're comfortable with USB storage being
disabled on** -- this is real enforcement, not a simulation, so this repo
can't verify it for you beyond the build. A full pass:

1. Install the agent on a test VM (see below) and confirm it registers.
2. Plug in a USB flash drive; confirm it's usable (shows up in File
   Explorer) before any policy is applied.
3. In the console's **Policies** page, create a `block_usb_storage` policy
   targeting that endpoint (or its group, or "All endpoints"), enabled.
4. Within one policy poll interval (60s by default), confirm in
   `agent.log` that it applied the block, and that the already-inserted
   drive from step 2 stopped working (may require unplug/replug for that
   *specific already-connected* drive -- see the live-disable limitation
   above; a newly-plugged-in drive after this point should be blocked
   immediately with no replug needed).
5. Confirm the **Endpoints** page's "Policy Sync" column and the
   **Policies** page's sync-status view both show "Synced" for that
   endpoint.
6. Disable the policy (or delete it) and confirm within one poll interval
   that USB storage works again (plug in a drive after the unblock is
   logged -- it should just work).
7. Reboot the test VM with the policy enabled; confirm the block is still
   in effect immediately after boot (this is the startup-reconciliation
   path, not a live poll).
8. Run `uninstall.ps1` while a block is active; confirm the console output
   shows USB storage being unblocked, and confirm a drive works again
   afterward.

**`block_file_copy` manual test checklist** -- same "disposable VM, not
your own machine" caveat as above (this one deletes files on whatever USB
drive you plug in):

1. In the console, create a `block_file_copy` policy targeting a test
   endpoint (or its group / all endpoints), enabled, with extensions e.g.
   `pdf, docx`.
2. Within one policy poll interval, confirm `agent.log` shows
   `[POLICY] block_file_copy = True. Now blocking file copy to USB for
   extensions: pdf, docx.` and, once a drive is plugged in, a
   `block_file_copy now watching <drive> for extensions: ...` line.
3. Copy a `.pdf` onto the drive. Confirm it gets deleted (check
   `agent.log` for a `deleted <path>` line, and confirm the file is gone
   from the drive) -- for an ordinary-sized file this should happen well
   under a second after the copy starts.
4. Copy a `.txt` (not in the blocked list) onto the same drive; confirm it
   is left alone.
5. **Confirm the reactive-not-preventive limitation for yourself**: copy a
   very small/fast `.pdf` and watch closely -- depending on timing you may
   see it exist on the drive for a brief moment before disappearing. This
   is expected, not a bug -- it's exactly the limitation documented above.
6. Add the test endpoint's group as the policy's **excluded group**;
   confirm within one poll interval that `agent.log` shows
   `block_file_copy = False` (unblocked) for that endpoint, and that a
   `.pdf` copied to a drive on it is no longer deleted. Confirm the
   Policies page's sync-status view shows that endpoint as **Excluded**,
   not **Overridden**.
7. Disable (or delete) the policy; confirm file copies of any extension
   work normally again.
8. Stop the agent service entirely while a block is active; confirm files
   copy normally while it's stopped (there's nothing to uninstall/reverse
   for this channel -- see "No persistent system state" above), then
   confirm blocking resumes automatically once the service is started
   again (startup reconciliation, same as `block_usb_storage`).

See "Print security" above and `docs/print-security.md` for the print
manual test checklist.

## 6. File activity monitoring

The **File Activity** page (any authenticated role can view it, `read_only`+
-- same as Policies) shows a paginated, filterable table of file operations
the agent observed for each endpoint: endpoint, user, event type, file name
(plus the previous path for a rename/move, or the source of a copy), the
SHA-256 (first 12 characters; hover for all of it, or copy it -- or why
there is none), the type detected from the file's bytes, its sensitivity
level (see **Sensitive file classification** below), location, and time.
Filters: endpoint, event type, location, detected type (values served by
the API from the same list ingestion validates against), and date range.
This is **detection/logging only** -- nothing described here is ever
blocked. File activity itself only records metadata (path, name,
extension, size, hash, detected type, what happened); file *contents* are
only read for sensitive-data discovery, under a `pii_discovery` policy.

### What's watched

For whoever is logged in at the console (resolved via the same WTS session
lookup `LoggedInUserResolver` already uses for `logged_in_user` on
register/heartbeat):

- Desktop, Downloads, Documents (resolved via that user's actual profile
  directory in the registry, not a path guess -- see "How it works" below;
  the agent runs as LocalSystem, so `Environment.GetFolderPath` alone would
  resolve to *SYSTEM's* folders, not the interactive user's).
- That user's mapped network drives -- best-effort, and only captured at
  the moment the console user is (re-)resolved (service start, reboot, or a
  user logging on/off/switching), **not** continuously -- a drive mapped
  after that point isn't picked up until the console user changes again.
- Any currently-attached USB drive, detected by polling (every
  `Agent:FileActivityPollIntervalSeconds`, default 10s) rather than a
  Windows device-change notification, since a Worker Service has no native
  message pump to receive `WM_DEVICECHANGE` on without adding one. This
  means up to ~10s of latency between plugging in a drive and monitoring
  starting for it -- acceptable for visibility, unlike the instant reaction
  `IUsbEnforcer` needs for actual blocking.

Watching starts/stops (and any failure, e.g. an inaccessible network
share) are logged to `agent.log`, same as everything else in this agent.

### What's captured, and what's approximated

Windows' `FileSystemWatcher` (what this is built on) cannot cleanly
distinguish all six operations the original spec called out. Here's exactly
what you get, so this doesn't get overclaimed:

| Operation | How it's detected | Reliability |
|---|---|---|
| **Create** | `Created` event | Reliable for genuinely new files. |
| **Copy** | A `Created` event, reclassified by the manager's database (migration 0027) | Windows gives no copy signal, so the agent reports `create` + `file_hash`. On insert, the database turns a `create` into `copy` (with `source_path`) when the same endpoint observed the same SHA-256 within the previous 7 days at a *different* path that, per its history, still holds that content (not since deleted, renamed away, or changed). See **Copy detection** below for the rules and limits. |
| **Delete** | `Deleted` event | Reliable. |
| **Rename** | `Renamed` event, old/new parent directory match | Reliable when the rename stays in the same folder. Recorded with `old_path` (the previous full path) and `file_path` (the new one). |
| **Move** | Cross-folder: a `Deleted` + `Created` pair, correlated by the manager's database (migration 0028). Also a `Renamed` event whose old/new parent folders differ, when Windows reports one that way | Windows reports a move to another folder -- even a sibling folder under the same root -- as `Deleted` then `Created` (verified on Windows 10/11). The database turns the pair into one `move` (with `old_path`) in either arrival order (migrations 0028, 0032): by content (the deleted path's last recorded SHA-256), or by the same file name plus a creation time older than the delete (a moved file keeps it; a new or copied file doesn't) with exactly one candidate. The delete row is kept as evidence but marked `superseded_by` the move, and the console list and file-activity reports show the move once. See **Move detection** below. |
| **Modify** | `Changed` event (name/last-write/size only, not attributes/ACLs) | Windows fires several `Changed` notifications for one logical save (many editors write in multiple flushes). The agent debounces them per path: one `modify` row once 750 ms pass with no further change to that file (or at most every 10 s while it keeps changing, e.g. a log), carrying the size/user captured at the burst's last notification. A create/delete/rename of the same path first emits the pending `modify`, so order is preserved; pending modifies are recorded, not dropped, when the service stops. Saves more than 750 ms apart are separate rows. |

**`file_hash`** is the SHA-256 of the file's bytes, as 64 lowercase hex
characters (migration 0026). It's taken when a `create`, `rename` or
`move` is recorded, and for a `modify` once, when the debounced event is
emitted (so it reflects the settled file, not each raw notification). A
`create` whose file is still being written (a copy engine holds the
destination until it finishes -- on Windows even small copies usually
lose that race) is held until that burst settles and hashed once more
then, sharing that one hash with the burst's `modify`. A `delete` never
has one. It is null, with the event still recorded,
whenever the file can't be hashed completely: it's gone, locked by
another process, larger than `FileHashMaxFileSizeBytes` (default 100 MB,
configurable; 0 disables hashing; never a hash of just part of a file),
or it changed while being read. The file is streamed in fixed-size
chunks, never loaded whole. It's read while allowing other programs to
keep it open, so a document an editor holds open can still be hashed;
a length/last-write-time check before and after the read rejects most
concurrent writes, but it isn't an atomic snapshot -- an in-place write
that changes neither during the read can't be detected. The hash goes
through the same encrypted queue as the rest of the event, and is what copy
and move detection compare (see below). When there is no hash, the event
says why in `hash_skip_reason` (migration 0032): `gone`, `too_large`,
`locked`, `access_denied`, `changed_while_hashing`, `disabled` or `error`
-- observability only; it never changes what is hashed or the size limit.
A `create` also records `file_created_at`, the file's own creation time,
used as move evidence.

**`detected_file_type`** (migration 0029) is the file's type identified
from its bytes (signatures, not the extension): `pdf`, `png`, `jpeg`,
`gif`, `zip`, `docx`, `xlsx`, `pptx`, `ole2` (legacy .doc/.xls/.ppt/.msi),
`exe`, `dll`, `text`, `csv`, `json`, `empty`, or `unknown` when the bytes
match none of these. It's taken alongside `file_hash` (never on a delete)
and is null when the file couldn't be read. `extension` is unchanged, so a
renamed executable shows as extension `txt`, detected `exe` -- the console
flags that mismatch. Only the first 8 KB are read (for ZIP files, also the
archive's directory at the end of the file -- entry names only, capped at
1 MB), whatever the file's size, and nothing is ever executed or
decompressed. Text, CSV and JSON are judged from that 8 KB sample, so they
are a heuristic, not a validation of the whole file.

**Copy detection** (migration 0027) runs in the manager's database, as a
trigger on `file_events` -- not in the agent, which keeps reporting
`create`, and not in the ingestion route, which rejects `copy` and
`source_path` from agents. A `create` becomes `copy` when all of these
hold:

- it has a `file_hash`, and the file isn't empty (every empty file has the
  same hash);
- the same endpoint recorded that hash at a different path, with
  `occurred_at` in the 7 days before this event's own `occurred_at` (so an
  agent uploading late after being offline still correlates);
- nothing later in that window shows that path stopped holding the content:
  no delete of it, no rename/move away from it, no later event there with a
  different or unknown hash. This is what keeps a cross-folder move, which
  Windows reports as delete-then-create, from being called a copy.

If several paths qualify, the most recently observed one is the
`source_path` (ties: alphabetically first path), so a copy of a copy
names the copy. Only the inserted `create` is ever changed: `modify`,
`delete`, `rename` and `move` are never reclassified, and one create is
at most one event. `old_path` is not reused for this -- after a copy the
source still exists at its own path, which is not what a previous name
means.

Limits: a source only counts if this agent observed it with a hash in the
window, so copying an old, untouched file is still a `create`; a
destination the agent couldn't hash (over `FileHashMaxFileSizeBytes`, or
still locked once its burst settled) stays `create`; identical content
created independently (e.g. two identical small generated files, Office
`~$` lock files with the same owner) is indistinguishable from a copy; a
move between drives, which Explorer performs as copy then delete, becomes a
`move` when the source's delete follows within 10 seconds (migration 0032,
below), and otherwise stays `copy` followed by `delete`; paths are compared
exactly as Windows reported them.

**Move detection** (migration 0028) is the same database classifier as
copy detection -- one trigger decides, for each `create`, between move,
copy and plain create, so the two can't disagree. A `create` of path B with
a `file_hash` H becomes `move`, with `old_path` = A, when:

- a `delete` of a different path A on the same endpoint has `occurred_at`
  within 60 seconds before the create's own `occurred_at` (inclusive at
  both ends; the events' own times, so a pair uploaded late still
  correlates);
- A's last recorded event before that delete carried H -- deletes never
  carry a hash, so that is the evidence of what was deleted. If A's last
  known content is different or unknown (NULL), or B has no hash, the pair
  stays delete + create;
- nothing happened at A between the delete and the create, and that delete
  hasn't already been used by another move (each delete is consumed once).

Several qualifying deletes: the latest one wins, ties by path. A move is
checked before a copy: a delete within 60 seconds is a better explanation
than the same content living elsewhere, and the copy rule already refuses
deleted sources. The delete row stays in `file_events` (it's the raw
evidence) with `superseded_by` set to the move's id.

A file moved within the modify debounce window of its last write (750 ms,
up to 10 s for a file written continuously) has no known content at A --
the write's pending `modify` is flushed by the delete, when the file is
already gone -- so the content rule declines; the name rule below still
applies.

**Move detection, both orders and pre-existing files** (migration 0032).
Each watched root has its own watcher, so a move between roots reaches the
manager as delete-then-create *or* create-then-delete (about half of real
pairs arrive create-first), and a file that was already at A before
monitoring started has no recorded content there. On a live endpoint the
0028 rule alone found no moves at all for these reasons. 0032 adds:

- **Name rule.** A `create` of B becomes `move` from A when a `delete` of A
  on the same endpoint, in a *different* folder, with the same file name
  (case-insensitive), happened within 10 seconds before it; B's creation
  time (`file_created_at`) is at least 2 seconds before that delete (a
  moved file keeps its creation time on the same volume; a newly written
  or copied file gets a fresh one); A wasn't re-created in between; and
  **exactly one** such delete qualifies -- two candidates is ambiguous and
  nothing is paired. It works without a hash (a large or locked file still
  moves), but is vetoed when A's last known content and B's content are
  both known and differ.
- **Create-first order.** When the delete of A arrives after the create,
  an `AFTER INSERT` trigger on deletes converts a `copy` (whose
  `source_path` is A, nothing else at A since) or `create` recorded within
  the previous 10 seconds into the `move` (`old_path` = A, `source_path`
  cleared), using the same evidence: content first, else the name rule
  with exactly one candidate. The delete is marked `superseded_by` it,
  exactly as for the delete-first order.

Unchanged: 0028's content rule and its 60-second delete-first window, the
copy rule, endpoint identity in every match, each delete consumed by at
most one move. A delete more than 10 seconds after a create is never its
origin. Limits: NTFS "tunnelling" can give a file created in a folder
where a same-named file was deleted within 15 seconds the old creation
time, but the name rule only pairs across *different* folders; a move
between volumes doesn't keep the creation time, so without known content
at A it stays copy/create + delete.

**Sensitive file classification** (migration 0033). Every completed PII
discovery scan also records the file's sensitivity level in
`file_classifications` -- including scans that found nothing, which
`pii_scan_events` (positive matches only) never recorded. The level is a
summary of the existing detector's findings, not a second classifier:

| Level | When |
|---|---|
| `restricted` | a checksum-verified finding (Luhn-valid card, mod-97-valid IBAN: risk 95-98 -- only these can reach 90), or bulk (10+ instances of one detector/rule in the file) |
| `confidential` | any other finding (pattern-only built-ins, custom regex/keyword rules) |
| `internal` / `public` | no findings: the policy's **Files with no findings are classified as** setting (`unmatched_classification`, default `internal` -- finding nothing doesn't prove a file is public) |

The table enforces that a sensitive level has findings and a non-sensitive
one has none. It's append-only (the history is kept); a file's current
level is its latest scan (`file_classifications_latest`, a view that keeps
the table's row-level security). The File Activity page shows it per row
(hover for findings, risk, when and how it was scanned); a move or rename
the agent didn't re-scan shows the level from its previous path, marked as
such. Files outside a `pii_discovery` policy's scope, of other types, or
over the size limits are never classified and show "not scanned" -- never a
guessed level.

**On-demand scanning** (`force_scan`). Re-scans the files already in the
watched locations -- files that existed before monitoring started, or
haven't changed since -- through exactly the same gated pipeline as
on-change scans (active `pii_discovery` policy and its locations, scanned
extensions, the 5 MB / 25 MB size caps, extraction limits, detectors,
masking). Only roots the agent is currently watching and the policy scopes
are walked; reparse points, system files and cloud placeholder files
(OneDrive "online-only", which reading would download) are skipped. One
run at a time, at most `OnDemandScanMaxFiles` (default 2,000) candidate
files with a `OnDemandScanFileDelayMilliseconds` (25 ms) pause between
files; hitting the cap is stated in the command result. Reading files
raises no file activity events. Results are ordinary `pii_scan_events`
(so findings become incidents exactly as on-change ones do) and
`file_classifications` rows, both marked `scan_trigger = 'on_demand'`.

**Detectors, confidence and threshold** (migration 0034). The detection
engine (`agent/Services/PiiDiscoveryDetector.cs`) is local and offline --
regexes, checksums, label rules and one small heuristic; no ML model or
external service. A `pii_discovery` policy enables any of these built-ins
(names as stored in `detection_type`; the one list is
`manager/server/src/lib/piiDetectionTypes.js` = `agent/Services/PiiDetectionTypes.cs`,
checked against each other, the console and the database by
`test/piiDetectionTypesConsistency.test.js`):

| Detector | Finds | Precision lever |
|---|---|---|
| `card_number` | 13-19 digits, spaces/dashes allowed | Luhn checksum |
| `iban` | IBAN, any case | mod-97 checksum |
| `bank_account` | 8-20 digits **only after an account label** (`Account number:`, `A/C No`, `Bank account #`, `account_number=`) | label required; dashed CNICs, Pakistani mobiles and filler (`00000000`) are left to their own detectors |
| `national_id` | Pakistani CNIC (5-7-1) | shape + context |
| `phone` | Pakistani mobile (03xx / +92 3xx), any `+`-prefixed international number (8-15 digits), local numbers after `Tel:`/`Phone:`/`Mobile:` | `+` or a label required for non-Pakistani formats |
| `email` | common addresses (`user@example.com`, `first.last@example.co.uk`, `user+tag@...`) | structure checks; asset names like `logo@2x.png` rejected |
| `passport_number` | Pakistani passport shape (2 letters + 7 digits) | context |
| `customer_id` / `order_id` | an identifier **only after a customer/order label** (`Customer ID: CUST-12345`, `Order #: 12345`, `order_id=ORD-2026-00123`) | label required; bare numbers need 4+ digits |
| `address` | addresses with house/street/sector/city/postal parts (`House 12, Street 4, F-8, Islamabad`, `123 Main Street, Lahore`) | heuristic: needs a house, street or area part and 3+ part types (2+ with an `Address:` label) on one line |
| `date_of_birth` | a real, past, plausible date **only after a birth-date label** (`DOB:`, `Date of Birth:`, `date_of_birth=`, `Born on`) | impossible (31/02), future or 130+-year-old dates rejected |

Plus the policy's custom regex rules (500 ms match timeout each) and
keyword rules. Values near `test`, `sample`, `example`, `dummy`... are
suppressed as placeholders. Every reported value is masked on the agent
(`4111 **** **** 1111`, `a***@contoso.com`, `**/**/2002`, `****, Lahore`).

`confidence` is a deterministic **evidence score** (0-1, two decimals), not
a probability: a base per kind of evidence plus named signals --
checksum-validated 0.95 (+0.03 with context words), email 0.80 (+0.08),
labeled DOB 0.85 (`born` 0.75; -0.05 for a two-digit year or a day/month
ambiguity), labeled bank account 0.70-0.75 (+0.10 bank context),
customer/order id 0.60 (+0.10 letter prefix, +0.10 explicit `ID`/`Number`
label), shape-only CNIC/phone/passport 0.65 (+0.15-0.20 context),
international phone 0.60, address 0.40 + 0.10 per part type (+0.10 label,
max 0.80), custom regex 0.60, keyword 0.50. Anything without a passing
checksum is capped at 0.89. `risk_score` is confidence x 100, raised to 100
for bulk (10+ of one type in a file).

**Minimum confidence** (`discovery_config.min_confidence`, the policy
form's *Minimum confidence*): detections scoring below it are dropped on
the agent -- no event, incident, alert, or effect on classification or
bulk counts. Validated 0-1 by the API (and a table check); absent = 0,
which reports everything, as before the setting existed.

**Sensitive-data discovery in documents.** Besides `txt`, `csv`, `log`
and `json`, the PII scan (still gated by an active `pii_discovery` policy,
location and extension exactly as before) now reads `docx`, `xlsx` and
`pdf`: their text is extracted and run through the *same* detectors
(see **Detectors, confidence and threshold** below) with the
same confidence/risk scoring, and each detection records its
`content_source` (`text`, `docx`, `xlsx` or `pdf`, migration 0030). Only
masked values are ever stored; extracted text never leaves the scan.

- DOCX: body, headers, footers, footnotes, endnotes, comments, table cells
  and tracked deletions (text removed from view but still in the file);
  runs are joined as Word displays them. XLSX: every worksheet (hidden
  ones too): shared and inline strings, numbers and cached formula
  results (not the formulas). PDF: the text the file contains, in content
  order -- no OCR, so a scanned (image-only) PDF yields no text.
- Limits: documents over `PiiDocumentMaxFileSizeBytes` (25 MB) aren't
  scanned; at most 2,000,000 extracted characters, 500 PDF pages (and a
  30-second budget checked between pages), 50 worksheets, 1,000,000
  cells, 1,000,000 shared strings, 10,000 archive entries, and 64 MB
  decompressed per document part. Hitting a text/page/cell limit scans
  what was extracted and logs it.
- Hostile or broken files never crash the agent and never cost the file
  event: a DOCX/XLSX part with a suspicious compression ratio (a
  decompression bomb) is refused before decompressing, the decompressed
  stream is hard-capped even if the archive lies about sizes, XML DTDs are
  prohibited (no external entities), password-protected PDFs and Office
  files, malformed files and a document whose bytes aren't what its
  extension claims are skipped with a logged reason.
- Not supported: legacy `.doc`/`.xls`/`.ppt`, `pptx`, OCR.

**`old_path`** is set only from a real Windows rename notification, so
it's present on `rename` (and `move`) rows and null on everything else.
It's never inferred. Renaming a *folder* is reported for the folder
only, which is skipped as not a file event, so the files inside it get no
event and no new path.

**`user_name`** is the Windows console user (`DOMAIN\user`, the same
`LoggedInUserResolver` value as the endpoint's `logged_in_user`) recorded
*at the time of the event*. For Desktop/Downloads/Documents/network-drive
events, it's the user whose folders or drive mapping the watcher was built
for. For USB events, it's whoever is at the console when the event is
handled. It's null if nobody is logged in. This is **attribution, not
proof**: `FileSystemWatcher` doesn't report which account or process made a
change, so activity by a service, a scheduled task, or a remote session is
still attributed to the console user. Rows recorded before migration
`0023_file_event_user_and_old_path.sql`, and events from agents older than
this change, have both fields null. Nothing is backfilled, because there's
no trustworthy historical source.

Additional known limitations, all inherent to `FileSystemWatcher` rather
than something a config change fixes:

- **Buffer overflow under heavy burst activity** (e.g. extracting a large
  archive) can silently drop events; the agent requests a larger-than-default
  internal buffer and logs a warning via the watcher's `Error` event when
  this happens, but some events may still be missed in extreme cases.
- **`occurred_at` is when the agent's handler ran**, not a true filesystem
  timestamp (the API doesn't expose one) -- normally milliseconds of lag,
  more if the agent is busy or the file event queue is deep.
- Watching a large network share recursively (`IncludeSubdirectories =
  true`) can generate significant event volume and some remote I/O load;
  there's no scoping/exclusion-list option in this milestone.

### How it works (agent)

`agent/Services/FileActivityWatcher.cs` runs one `FileSystemWatcher` per
watched location. On a fixed tick (`Agent:FileActivityPollIntervalSeconds`,
default 10s) it: re-resolves the logged-in console user and rebuilds the
Desktop/Downloads/Documents/network-drive watcher set if it changed (so a
service that starts before anyone logs in -- the normal case right after
boot -- picks up monitoring as soon as someone does, instead of never
watching anything that session); polls `DriveInfo.GetDrives()` for
currently-attached removable drives and adds/removes USB watchers to match;
and checks whether it's time to flush the local queue.

**Resolving the logged-in user's folders/drives from a SYSTEM service**:
`Environment.GetFolderPath(SpecialFolder.Desktop)` and friends would return
*SYSTEM's* profile, not the interactive user's, since the agent runs as
LocalSystem. Instead: the resolved username is translated to a
`SecurityIdentifier`, which is used to read
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\<SID>\ProfileImagePath`
for the real profile directory, and `HKEY_USERS\<SID>\Network` for that
user's mapped drives (each subkey there is a drive letter with a
`RemotePath` value) -- `DriveInfo.GetDrives()` alone would see none of a
different session's interactively-mapped drives, since `net use` mappings
are scoped to the logon session that created them. Both registry reads are
best-effort: if the user's hive isn't loaded, or the profile lookup fails,
the agent logs a warning and simply skips that part of monitoring for the
session rather than failing the whole watcher.

**Buffering and offline safety**: every detected event is enqueued to
`agent/Services/FileEventQueue.cs`, an append-only, file-backed queue at
`%ProgramData%\EndpointDLP\file-events-queue.jsonl` (one JSON object per
line) -- **not** an in-memory-only buffer, so events survive a crash or
service restart between being detected and being successfully uploaded.
`FileActivityWatcher` flushes a batch (`POST /api/agents/file-events`)
whenever either `Agent:FileActivityFlushIntervalSeconds` (default 20s) has
elapsed since the last attempt, or the queue has grown past
`Agent:FileActivityBatchSize` (default 200) events, whichever comes first;
that same batch-size value also caps how many events go out per call. A
failed upload (manager unreachable) leaves the queue file untouched --
nothing is removed until the manager actually accepts the batch -- so the
agent keeps accumulating locally and catches up automatically once
connectivity returns, the same "never silently drop data while offline"
principle used by heartbeat backoff and cached-policy enforcement
elsewhere in this agent. This monitoring is **always active**, not gated
behind a policy toggle -- it's a visibility feature (like heartbeat/
inventory), not an enforcement channel.

### Retention

`file_events` and `print_events` have **no automated pruning** as of this
milestone -- on a fleet with meaningful activity, these tables can grow
quickly (a single busy endpoint doing routine work can produce hundreds of
rows a day). Treat this as a known follow-up: a scheduled cleanup job
(e.g. `pg_cron`, or an external job hitting Supabase on a schedule) with a
retention window -- possibly different per `location_type` for
`file_events` -- should land before running this against a real fleet for
any length of time. Nothing in this milestone depends on old rows being
purged, so adding retention later is non-breaking.

### Verifying it's working

1. Install/run the agent (see below) on a machine where you're logged in
   at the console, pointed at your manager.
2. Create, edit, rename, move, and delete a file in Desktop, Downloads, or
   Documents; plug in a USB drive and do the same on it.
3. Within `Agent:FileActivityPollIntervalSeconds` (10s) of the activity,
   check `agent.log` for `Watching <location> at <path>` lines confirming
   the relevant watcher started, and within
   `Agent:FileActivityFlushIntervalSeconds` (20s) for a `Flushed N file
   activity event(s) to the manager` line.
4. Open the console's **File Activity** page and confirm the events appear
   (endpoint, correct event type, file name, location, timestamp) --
   refresh/re-apply filters to see new pages, since this page doesn't
   auto-update live.
5. Stop the manager (or disconnect networking) briefly, generate a few more
   events, then restore connectivity -- confirm `agent.log` shows the
   upload failing and retrying, then succeeding once reachable again, and
   that those events eventually show up in the console too (nothing lost).

## 7. Install/run the agent

Requires the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
on the machine you build on, and the .NET 8 runtime on the machine the
agent runs on (a framework-dependent publish is used below).

### Quick local test (runs as a console app, not a service)

Generate an enrollment code first from the admin console's "Add computer"
button (or `POST /api/enrollment-codes` directly), then:

```powershell
cd agent
dotnet run -- --Agent:ManagerBaseUrl=http://localhost:4000 --Agent:EnrollmentCode=<code>
```

`AddWindowsService()` is a no-op when the process isn't actually running
under the Service Control Manager, so this is safe to use for local testing
without installing anything.

### Install as a real Windows Service

1. In the admin console, open **Endpoints -> Add computer** to generate a
   single-use enrollment code (expires in 24h -- generate it right before
   you install, not in advance).
2. From an **elevated** PowerShell prompt on the target machine:

```powershell
cd agent
.\install.ps1 -EnrollmentCode "<code>" -ManagerUrl "http://your-manager-host:4000"
```

This publishes the project, copies it to
`%ProgramFiles%\EndpointDLP\Agent`, and creates a Windows Service named
`EndpointDLPAgent` (auto-start, running as LocalSystem) pointed at the
given Manager URL. To remove it:

```powershell
.\uninstall.ps1
```

### How the agent finds the Manager

Precedence (highest wins), all standard .NET configuration providers:

1. Command-line: `--Agent:ManagerBaseUrl=http://host:4000` (what
   `install.ps1` bakes into the service's `binPath`)
2. Environment variable: `Agent__ManagerBaseUrl`
3. `appsettings.json` (`Agent.ManagerBaseUrl`, defaults to
   `http://localhost:4000`)

### What the agent does

1. On first run, checks for `%ProgramData%\EndpointDLP\config.json`. If
   absent, generates a device GUID and calls `POST /api/agents/register`
   with hostname/OS version/agent version/device GUID/logged-in user/the
   configured enrollment code, then saves the returned token + GUID to that
   file. Registration fails if the code is missing, invalid, expired, or
   already used -- generate a fresh one and reinstall in that case.
2. Every 30s (configurable via `Agent:HeartbeatIntervalSeconds`), calls
   `POST /api/agents/heartbeat` with `Authorization: Bearer <token>`.
3. On a `401` (manager doesn't recognize the token -- e.g. the Supabase
   table was reset), it re-registers using the same device GUID, which
   reissues a fresh token server-side.
4. Network/manager failures retry with exponential backoff (5s up to 5min)
   instead of crashing the service.
5. Separately, every 60s (configurable via `Agent:PolicyPollIntervalSeconds`
   -- a different loop/interval than heartbeat on purpose, so one never
   delays the other), calls `GET /api/agents/policy` with the same bearer
   token, compares the result against the local cache
   (`%ProgramData%\EndpointDLP\policy.json`), and if it changed: applies
   real enforcement via `IUsbEnforcer`/`IFileCopyEnforcer`/`IPrintEnforcer`
   (see "Policies" above), and only on success saves the new cache and
   calls `POST /api/agents/policy/ack` -- a failed enforcement action is
   logged at `Error` level and never reported to the manager as applied.
   On every service start (covers reboot), it re-applies the last cached
   policy immediately, before the first poll. If the manager is
   unreachable, it keeps enforcing whatever's in the cache -- it does not
   fail open to "no restrictions". Before any policy has ever been
   fetched, the safe baseline is no restrictions. See "Policies" above for
   the full picture.
6. Separately, on a fixed tick (`Agent:FileActivityPollIntervalSeconds`,
   default 10s), `FileActivityWatcher` re-resolves the logged-in console
   user's Desktop/Downloads/Documents/mapped-network-drive watchers and
   polls for attached USB drives, queues every detected file event to a
   local file-backed queue, and flushes batches to
   `POST /api/agents/file-events` on its own interval/size threshold --
   see "File activity monitoring" above for the full picture. Always
   active, not gated by any policy.
7. Separately, `BrowserUploadDetector` subscribes once (for the agent's
   whole lifetime, not on a poll tick) to a global UI Automation event for
   file-open dialogs appearing over a monitored browser process, queues
   every detection to its own local file-backed queue, and flushes batches
   to `POST /api/agents/browser-upload-events` on a tick
   (`Agent:BrowserUploadFlushIntervalSeconds`, default 20s) -- see
   "Browser upload detection" below for the full picture, including why
   this is detection/logging only. Always active, not gated by any policy.
8. While a `block_printing` policy is enabled and effective,
   `WindowsPrintEnforcer` watches every installed printer for new jobs,
   pauses/deletes them, and queues a detection event for each to its own
   local file-backed queue, flushing batches to
   `POST /api/agents/print-events` on the same timer that rescans for
   newly-installed printers -- see "Print security" above for the full
   picture.
9. Logs to `%ProgramData%\EndpointDLP\logs\agent.log` (no rotation yet --
   fine for this milestone, revisit later).

## 8. Browser upload detection (heuristic, detection-only)

**Read this whole section before treating anything from this feature as
confirmed fact.** This is a best-effort heuristic detector, not a reliable
upload blocker, and it does not block anything.

### Browser upload security, Phase 2 (`enforcement: extension`, migration 0042)

A managed Chrome / Edge extension (`browser-extension/`) withholds selected
files from the page until the agent decides. It reaches the agent through a
native-messaging host (the agent executable, registered by `install.ps1`)
and the service's broker pipe. Supported uploads (file inputs, drag and
drop, paste) are blocked before any byte leaves -- a row says "Blocked by
Aegis-DLP" only when the extension's report carried the agent's decision
token. Fail-open / fail-closed applies when no decision can be had. Upload
completion is never claimed, and closed shadow DOM, the File System Access
API and browsers without the extension are not covered. Details, protocol,
deployment and test results: [`docs/browser-upload-security.md`](docs/browser-upload-security.md), Part B.

### Browser upload security, Phase 1 (`monitor_browser_uploads`, migration 0041)

Full documentation: [`docs/browser-upload-security.md`](docs/browser-upload-security.md).
Phase 1 adds analysis on top of the file-picker signal described below.
Each observation gets:

- the page host (never the full URL);
- file metadata and a SHA-256 with an explicit status;
- content-aware classification with the existing PII engine (text, CSV,
  JSON, DOCX, XLSX, PDF with a text layer), with categories and counts
  only, never values;
- a dedicated, warn-only policy evaluation;
- a risk score.

Two things Phase 1 events still do not do:

- **They do not confirm uploads.** Every event is a file *selection*, with
  `upload_status = unknown`.
- **They do not block uploads.** A policy can decide `block`; that decision
  is recorded with `enforcement_status = block_not_supported`, and
  `effective_action` is only ever `monitor` or `warn` (blocking is Phase 2,
  above).

Unsupported, encrypted, oversized or partly scanned files are reported as
`unknown`, never as clean. The sections below describe the original detection signal, which
Phase 1 keeps. Changes since then:

- the address bar is reduced to a host;
- `high` confidence is produced when that host is a known file-sharing
  service;
- with a policy, the policy's own scope replaces the `block_file_copy`
  extension list.

### Why this exists, and why it doesn't block

Real-time, reliable detection of "a file was uploaded to Google Drive/
Dropbox/OneDrive/Gmail/etc from inside a browser" is genuinely hard without
either a browser extension (a separate install, a different trust boundary
than this agent) or deep packet/proxy inspection (heavy infrastructure,
out of scope for this system's architecture as it stands). This milestone
implements detection via **local signals only**, and is explicit about
what that does and doesn't catch rather than overclaiming coverage.

### What's watched

`BrowserUploadDetector` (`agent/Services/BrowserUploadDetector.cs`) wraps
`FileDialogWatcher`, which subscribes once, globally, to the Windows UI
Automation `WindowOpenedEvent`. When a window opens with the standard
file-dialog window class (`#32770`) owned by a monitored browser process
(Chrome, Edge, or Firefox -- matched by process name, see
`BrowserProcessMonitor`), it tracks that dialog's filename field live and
records whatever value was last in it when the dialog closes, for **any**
reason.

### Confidence levels (and why there's currently only one in practice)

Every event carries a `confidence` (`low`/`medium`/`high`) and a
mandatory `notes` field explaining why -- a bare tier with no reason is
exactly the kind of overclaiming this milestone is trying to avoid.

- **`medium`** -- the only tier this milestone actually produces. Means: a
  filename matching a monitored extension was present in a browser's
  file-picker dialog when it closed.
- **`high`** -- accepted by the schema (migration `0009`) but **not
  currently produced by the agent**. Reserved for a future signal that
  corroborates the file-dialog signal with something else (e.g. that same
  browser process having active network activity to a known upload
  domain shortly before/after). That correlation was deliberately **not**
  built for this milestone: a browser process having *some* connection to,
  say, `drive.google.com` around the same time a dialog closed is weak
  corroboration on its own (browsers keep many background connections
  open to sites the user isn't actively interacting with), and building it
  properly needs its own design pass (which domains, what time window,
  what to do with TLS-only visibility) rather than being bolted on here
  just to say a second signal exists. Accepting the value now means that
  future work won't need a schema migration just to widen the constraint.
- **`low`** -- also accepted by the schema, also not currently produced.
  Reserved the same way, for a future weaker/noisier signal someone may
  want to log without conflating it with the current medium-confidence
  one.

### What this catches

A monitored-extension file selected in Chrome's, Edge's, or Firefox's
native file-open dialog, while that dialog is still open or at the moment
it closes -- regardless of whether the user actually clicked Open,
Cancelled, or pressed Escape (see below for why that distinction isn't
available).

Which extensions count as "monitored" is **not** a second hand-maintained
list: `BrowserUploadMonitoredExtensions.Resolve()` reads the endpoint's
currently-effective `block_file_copy` policy (extensions the admin
actually configured -- see "Policies" above) and uses those; only when no
such policy is assigned to this endpoint's group yet does it fall back to
a small baseline list (`pdf, docx, doc, xlsx, xls, csv, txt, pptx, zip,
rar, 7z`). This re-reads the agent's cached policy once per detector tick,
so it's never staler than the agent's last successful policy fetch.

### What this deliberately does NOT catch

- **Open vs. Cancel.** This cannot distinguish "user clicked Open" from
  "user clicked Cancel/pressed Escape after selecting a filename." An
  earlier prototype tried hooking the dialog's Open button directly to get
  a precise signal; live testing showed the Open button isn't reliably
  identifiable apart from the first row of the file list (both can expose
  the same `AutomationId`), which risked the tool occasionally acting on
  the wrong UI element -- unacceptable for a passive monitor. That
  approach was dropped rather than shipped as a flaky "fix," which is why
  every event's `notes` field says this plainly instead of implying more
  certainty than the signal actually has.
- **Non-native/custom pickers.** A site or browser could in principle draw
  a fully custom in-page file picker that never triggers a standard OS
  dialog. Invisible to this detector.
- **Any browser other than Chrome, Edge, and Firefox**, or any upload path
  that doesn't go through a file-open dialog at all (drag-and-drop
  directly onto a page, for instance).
- **Whether an upload actually completed, to where, or of what size** --
  this only observes a filename in a dialog, never any network traffic.
- **Full paths for multi-select.** Windows sometimes puts quoted
  filenames only (no directory) in the field for multi-file selections; in
  that case `selected_file_path` may be filename-only.
- **Actually blocking anything.** Covered in more detail below, but worth
  repeating here: this is visibility, not enforcement.

### How it works (agent)

1. `FileDialogWatcher` reports each raw detection (browser process,
   filename, timestamp) to `BrowserUploadDetector`.
2. `BrowserUploadDetector` builds a `BrowserUploadEventItem` (adding
   confidence + notes) and enqueues it to a local file-backed queue at
   `%ProgramData%\EndpointDLP\browser-upload-events-queue.jsonl` -- same
   offline-safe shape as `FileEventQueue` (survives a crash/restart with
   nothing lost, since nothing is removed from the queue file until a
   flush is confirmed accepted by the manager).
3. On a fixed tick (`Agent:BrowserUploadFlushIntervalSeconds`, default
   20s) or once the queue passes `Agent:BrowserUploadBatchSize` (default
   200), it flushes a batch to `POST /api/agents/browser-upload-events`.
   A failed flush leaves the queue untouched for retry next cycle.
4. Always active from agent start, not gated by any policy -- this is a
   visibility feature (like heartbeat/inventory/file activity), not an
   enforcement channel like `IUsbEnforcer`/`IFileCopyEnforcer`/
   `IPrintEnforcer`.

### Retention

No automated pruning yet, same open follow-up as `file_events`/
`print_events` -- revisit together (see migration `0009`'s notes).

### Verifying it's working

The core UI Automation detection logic (`FileDialogWatcher`) was
originally built and manually tested as a standalone console prototype
against a real Chrome/Edge file-open dialog on Windows 11, confirming it
correctly identified the filename field and reported a medium-confidence
event on dialog close.

**That prototype testing is not the same as testing this agent
integration.** Porting it into `EndpointDlp.Agent` (namespace changes,
`ILogger` instead of `Console.WriteLine`, the policy-driven extension
resolver, the queue/flush wiring, the `UseWPF` addition to the agent's
`.csproj`) was done by careful pattern-matching against the rest of this
codebase, but **has not been rebuilt or re-run on a real Windows machine**
-- this environment has no Windows, no .NET SDK, and no network access to
install one. See the static verification report in this PR/commit for the
precise line between what was and wasn't checked. Before relying on this
in any real deployment:

1. `dotnet build` the agent on Windows and fix anything the port above
   introduced.
2. Run it locally (`dotnet run`, see "Install/run the agent" above),
   trigger a file-upload dialog in Chrome/Edge/Firefox with a
   monitored-extension file, and confirm an event appears in
   `agent.log` and, after the next flush, in the manager's Browser
   Activity page.
3. Confirm the `block_file_copy`-policy extension sync actually reflects
   policy edits made from the console (change a policy's extension list,
   confirm the next detection tick picks it up without an agent restart).

## 9. Incident management and alert center

Aggregation + UX milestone: the per-channel violation events described
above are unified into a proper incident record system with status
tracking, plus a real-time alert feed. No new enforcement -- this consumes
what the agent already reports.

### Schema (migration `0013_incidents_and_alerts.sql`)

- **`incidents`** -- one row per violation: `endpoint_id`, `policy_id`
  (nullable, unused in v1 -- see "Limitations" below), `source`
  (`usb`/`file_copy`/`clipboard`/`printing`/`browser_upload`), `summary`,
  `file_path` (nullable), `action_taken` (`blocked`/`logged`/`allowed`),
  `status` (`open`/`investigating`/`resolved`/`false_positive`),
  `created_at`/`updated_at`, `resolved_by` (FK to `profiles`),
  `resolution_note`.
- **`alerts`** -- the live feed: `incident_id` (nullable -- some alerts
  aren't tied to an incident), `type` (`incident_created`/
  `agent_offline`/`policy_changed`), `message`, `severity`
  (`info`/`warning`/`critical`), `created_at`, `acknowledged_at`,
  `acknowledged_by`. Published to `supabase_realtime`, so the Alert
  Center bell and the Dashboard's "Recent alerts" panel update live.
- RLS follows the repo's established pattern: any authenticated role can
  read (role/MFA-aware via `session_meets_role_requirements()`); all
  writes go through the service-role client, gated admin+ at the API
  layer (PATCH incident status, acknowledge alert).

### Qualifying event -> incident (v1 criteria)

Conversion is a pair of Postgres AFTER INSERT triggers (one per source
table), so every qualifying event becomes an incident **and** its alert
atomically, in the same transaction as the event insert -- no polling
job, nothing missed while the manager restarts, no "did we convert this"
bookkeeping. Only actual violations are incidentized, never pure
monitoring/logging events:

| Source | Event table | Qualifies when | action_taken |
|---|---|---|---|
| printing | `print_events` | `outcome` in (`blocked`, `attempted`) -- any enforcement action; `attempted` means the block may have failed and the job may have printed | `blocked` |
| browser_upload | `browser_upload_events` | `confidence` in (`medium`, `high`) -- heuristic detection at or above the medium tier (the only tier the agent currently produces) | `logged` |
| clipboard | `clipboard_events` (migration 0031) | every row -- the agent only sends findings: a sensitive or flagged-URL copy, or a blocked paste of sensitive content (see section 14) | `blocked` for `paste_blocked`, otherwise `logged` |
| screen_text | `screen_text_events` (migration 0031) | every row -- but nothing produces these yet (OCR isn't implemented) | `logged` |
| usb / file_copy | -- | **Nothing in v1.** USB storage is a registry toggle with no event stream; `block_file_copy` deletions are agent-local logs only (never reported to the manager). The `source` values are schema-valid so no migration is needed when those channels start reporting | -- |

The migration also backfills qualifying events that predate it, deduped
on `(endpoint_id, source, created_at)`.

### Alerts

Emitted automatically for:

- **Any new incident** -- written by the conversion trigger itself (type
  `incident_created`), so it can never be missed.
- **An endpoint going offline** -- the existing offline sweeper
  (`manager/server/src/lib/offlineSweeper.js`) writes an `agent_offline`
  alert for every endpoint it transitions online -> offline (only on the
  transition, not on every sweep).
- **A policy being created or changed** -- the policy routes
  (`manager/server/src/routes/policies.js`) write a `policy_changed`
  alert on POST and PATCH.

### Manager API

- `GET /api/incidents` -- paginated; filter by `status`/`source`/
  `endpoint_id`/date range. **Admin+ only** (see `routes/incidents.js`).
- `PATCH /api/incidents/:id` -- update `status` and/or `resolution_note`;
  moving to `resolved`/`false_positive` stamps `resolved_by` with the
  acting admin. **Admin+ only.**
- `GET /api/alerts` -- most recent alerts, newest-first. **read_only+.**
- `POST /api/alerts/:id/ack` -- mark acknowledged (stamps
  `acknowledged_by`). **Admin+ only.**

### Console

- **Incidents** page (tab visible to admin+): filterable/paginated table;
  click a row to open a triage modal where you change the status and add
  a resolution note.
- **Alert Center** (bell in the header, all roles): live recent-alerts
  feed with an unacknowledged-count badge and an Acknowledge action
  (admin+).
- **Dashboard**: "Policy violations" (total incidents, with the
  open/investigating split in the note), "Blocked print jobs", "Browser
  upload detections", and the "Recent alerts" panel are now backed by
  real data. "Blocked USB attempts", "Blocked file copies", "Sensitive
  files detected", and "Risk score" remain placeholders: the first two
  have no event data in this branch (see the qualifying table above), the
  last two depend on the deferred PII/sensitive-data milestone.

### Limitations / follow-ups

- `incidents.policy_id` is always null in v1: the agent's event rows don't
  report which policy (if any) was effective at the moment of the
  violation, and reconstructing that retroactively would need historical
  policy state that doesn't exist.
- USB/file-copy incidents -- and those Dashboard tiles -- wait
  on those channels reporting violation events to the manager (see the
  qualifying table above).
- `browser_upload` incidents are heuristic by design (see section 8) --
  treat them as "worth a closer look", not confirmed exfiltration.
- No retention/pruning of `incidents`/`alerts` yet (same caveat as the
  high-volume event tables), and alert delivery (email/SMS/Slack/Teams)
  is a future milestone.

## 10. Remote administration actions and agent health monitoring

Single-endpoint remote actions an admin can trigger from the console, plus a live per-endpoint health snapshot. Two independent additions, both from migration 0015_agent_health_and_commands.sql.

### Agent health monitoring (endpoint_health)

Every heartbeat (`POST /api/agents/heartbeat`) can now optionally include `cpu_usage_percent`, `ram_usage_percent`, `disk_usage_percent`, and `uptime_seconds`. The agent's collector (`agent/Services/AgentHealthCollector.cs`) gathers these via WMI, per-metric best-effort -- a single WMI query failing on a given machine reports null for just that metric, not a failed heartbeat. `uptime_seconds` is agent process uptime (since the Worker Service last started), not OS uptime -- a remote `restart_agent` action or a crash resets it even if the machine itself has been up for weeks.

Stored as one row per endpoint (`endpoint_health`), latest snapshot only -- not a history table in this version. Shown on the Endpoints page's Health column, updating live via Realtime; hover a row for uptime and last-updated time. A blank entry means no health data has arrived yet (older/newly-registered agent), not necessarily a problem.

### Remote actions (remote_commands)

From the Endpoints page's Actions menu, admin/super_admin can issue a single-endpoint command:

- `force_scan` -- an on-demand sensitive-data discovery scan of the files already in the endpoint's watched locations (see **On-demand scanning** under sensitive-data discovery). Acknowledged at once and run in the background; the command is marked completed (with a summary: files scanned, files with findings, files not scanned, and whether the file limit stopped it) or failed (no active `pii_discovery` policy, a scan already running, or the agent stopping) when it ends.
- `collect_logs` -- zips the agent's local log file and reports a summary (path, size, line count) in the command's result. Not uploaded anywhere -- this version has no Storage bucket configured -- so retrieving the zip means pulling it directly off the endpoint by hand.
- `refresh_policy` -- forces an immediate policy fetch/apply/ack, bypassing the normal poll interval and the resolved-hash-unchanged short-circuit. Reuses the exact same enforcement path the regular poll loop uses.
- `lock_workstation` -- locks the endpoint's currently active interactive session. See "How lock_workstation reaches the interactive session" below -- this is not a plain `LockWorkStation()` call, and requires someone to actually be logged in at the console.
- `restart_agent` -- see "How restart_agent survives its own process dying" below for the mechanism.
- `restart_endpoint` / `shutdown_endpoint` -- reboots/shuts down the whole machine via `shutdown.exe` (5s delay). The console requires an explicit confirmation modal before either fires, given how disruptive they are -- enforced in the frontend only; the backend route (`POST /api/endpoints/:id/commands`) accepts any valid command_type from an admin+ caller regardless.

Mechanism: the console call inserts a pending `remote_commands` row. The agent's `RemoteCommandWorker` polls `GET /api/agents/commands` on its own interval (`Agent:CommandPollIntervalSeconds`, default 30s -- separate from the policy/heartbeat loops, same "one loop's slowness never delays another" principle used throughout this agent), immediately POSTs an `acknowledged` ack to prove receipt before executing, then executes and POSTs a final `completed`/`failed` ack with a human-readable result. A command is only ever reported `completed` after the underlying action genuinely succeeded -- never optimistically -- same discipline as every enforcement channel elsewhere in this repo. Status/result update live on the Endpoints page (Last Command column) via Realtime.

### How restart_agent survives its own process dying

`ExecuteRestartAgent()`'s first implementation stopped and restarted its own Windows Service (`EndpointDLPAgent`) from within its own process, and reliably failed to come back: the process hosting that code was torn down as part of stopping itself, so the code meant to start it again never ran -- and this held true even with Windows Service Recovery configured, since a clean/intentional stop doesn't trigger the SCM's crash-recovery path.

The fix: rather than stopping/starting itself, `ExecuteRestartAgent()` launches a **detached helper process** (`cmd.exe`, via `Process.Start()` with `UseShellExecute = true`, which gives it no lifetime dependency on the agent process) that waits a few seconds, then runs `sc stop` and `sc start` against the service by name. Because the helper is a fully independent process, it survives the moment the agent service actually stops -- unlike code running inside the agent's own `Task.Run`, which dies along with it.

```csharp
var psi = new ProcessStartInfo("cmd.exe")
{
    Arguments = $"/c timeout /t 3 /nobreak >nul && sc stop {serviceName} && timeout /t 2 /nobreak >nul && sc start {serviceName}",
    UseShellExecute = true,
    CreateNoWindow = true,
    WindowStyle = ProcessWindowStyle.Hidden,
};
```

One honest caveat remains, and is worth keeping in mind rather than treating this as a fully closed loop: the `completed` ack fires on the helper process **launching successfully**, not on the restart having actually finished -- there's still no way for the (about to be stopped) agent process to confirm the outcome of an action that happens after it's gone. In practice this is a much smaller gap than before: launching the helper is a fast, simple, low-failure operation (versus the previous version's entire stop+start sequence needing to succeed inside a process that was already tearing itself down), so a `completed` ack now reliably correlates with the restart actually happening -- confirmed via live VM testing (`Get-Service` showing `Running` with a fresh process start time matching when the command was issued).

### A related fix: agent crashing under the Service Control Manager

While testing the above, a separate, unrelated crash was found and fixed: `Program.cs` unconditionally called `Console.OutputEncoding = System.Text.Encoding.UTF8` on startup. Under the Service Control Manager there's no console handle at all, so this threw `IOException: The handle is invalid` and crashed the process before the host could even start -- which SCM reports as error 1053 ("service did not respond to the start or control request in a timely fashion"), since the process never got far enough to signal it had started. This affected every command type, not just `restart_agent` -- any fresh service install would have hit it. Fixed by guarding the call with the same `WindowsServiceHelpers.IsWindowsService()` check already used elsewhere in `Program.cs` for content-root resolution.

### How lock_workstation reaches the interactive session

**The problem.** The agent runs as a Windows Service under the LocalSystem account (`install.ps1`'s `New-Service` with no `-Credential`), which Windows permanently confines to **Session 0** -- every version since Vista isolates services from any interactive user's desktop for security reasons. A plain `user32.dll!LockWorkStation()` call from this process operates on whatever desktop *this process* is attached to, which in Session 0 is a non-interactive, invisible one. Calling it directly was confirmed, live, on a real installed LocalSystem service, to always fail with `ERROR_ACCESS_DENIED` (Win32 error 5) -- correctly *reported* as a failure by the agent (never a false success), but never able to actually lock anything, because the capability itself didn't exist from that process. This is not fixable by adjusting error handling; it needed a different process to do the actual locking.

**The fix (`InteractiveSessionLauncher.cs`).** The service still never leaves Session 0. Instead, `lock_workstation` now:

1. Finds the active console session via `WTSGetActiveConsoleSessionId()`. If it returns `0xFFFFFFFF` -- nobody logged in at the console (e.g. sitting at the Windows logon/lock screen with no session behind it) -- the command fails immediately with a clear reason. Nothing is launched; there is nothing to lock.
2. Enables exactly three privileges on the service's own process token -- `SeTcbPrivilege` (required by `WTSQueryUserToken`), `SeAssignPrimaryTokenPrivilege` and `SeIncreaseQuotaPrivilege` (required by `CreateProcessAsUser` for a token representing a different user) -- and disables them again immediately after this operation completes. LocalSystem already silently holds all three; nothing new is granted to anyone, and the enabled window is only as long as this one operation takes.
3. Calls `WTSQueryUserToken` to obtain the **existing** logon token Windows already maintains for that session -- no password or credential is ever read, stored, or handled by the agent.
4. `DuplicateTokenEx`s that into a primary token, builds that user's environment block (`CreateEnvironmentBlock`), and calls `CreateProcessAsUser` with `lpDesktop = "winsta0\\default"` to launch **this same agent executable** -- never a separate binary -- onto the interactive desktop, passing exactly one fixed, internal-only argument (`InteractiveSessionLauncher.HelperArgument`) that can never be influenced by the remote command or any other external input.
5. `Program.cs` recognizes that argument before any normal host/service startup runs, calls `LockWorkStation()` from inside that momentary child process (which now genuinely has an interactive desktop to lock), and exits immediately with a deterministic code: `0` for genuine success, or the real Win32 error otherwise.
6. The service waits for that helper process (bounded timeout, 10s) and reads its exit code back directly -- `completed` is only ever reported if the helper's exit code says the lock genuinely happened. A timeout, a non-zero exit code, or any failure at any step in between (session lookup, privilege enable, token duplication, environment creation, process creation) is reported as `failed` with the specific real reason, never papered over.

No permanent helper process, service, scheduled task, or registry entry is created -- the child process exists only for the single call and exits immediately. Every native handle (both tokens, the environment block, the process/thread handles) is wrapped in a `SafeHandle`-derived type and released deterministically, including on every failure path.

**Expected behavior at the Windows logon screen.** If no one is logged in interactively (freshly booted machine sitting at the logon screen, or the console session has been logged off), `lock_workstation` correctly reports `failed` with `"No interactive user session is currently active at the console..."` -- this is expected, honest behavior, not a bug. There is no interactive desktop to lock in that state.

### Verifying it's working

1. Install the agent on a test VM/machine and confirm it registers and shows Online.
2. From the Endpoints page, click Actions on that row and fire `collect_logs`. Confirm the Last Command column shows pending -> acknowledged -> completed within a few seconds (agent poll interval, default 30s, plus execution time), and that hovering shows a result with a real zip path/size/line count.
3. Repeat for `refresh_policy`.
4. `lock_workstation` -- **success path**: with a real user logged in interactively at the console, fire the command and confirm the screen actually locks (the Windows lock screen/`LogonUI.exe` appears) within a couple of seconds, and that the Last Command result reads a genuine success message, not just "acknowledged". **Failure path**: at the Windows logon screen (no one signed in), fire the same command and confirm it reports `failed` with the "no interactive user session" reason -- not a crash, not a false `completed`.
5. On a disposable VM only: test `restart_endpoint` and `shutdown_endpoint`, confirming the confirmation modal fires first, and that the endpoint correctly shows Offline afterward (for shutdown) or comes back Online (for restart).
6. Test `restart_agent`; confirm `Get-Service EndpointDLPAgent` shows `Running` with a fresh process start time -- the fix has been verified to work reliably, but this is still worth confirming directly rather than trusting the console status blindly, same discipline as every other command here.
7. Confirm the Health column populates (CPU/RAM/disk/uptime) within one heartbeat interval (default 30s) of the agent starting, and updates live without a page refresh.

## 11. Self-protection (tamper resistance) and secure communications

Two related hardenings from `feature/self-protection` (migration
`0019_self_protection.sql`): making the agent resist casual/unauthorized
removal, and auditing that agent-to-manager communication is actually
secure rather than just claimed to be.

### Threat model and what this does NOT guarantee

This is deliberately scoped to the realistic threat: a non-admin user, or
a compromised low-privilege process, trying to disable or remove the DLP
agent to evade monitoring. It is **not** kernel-mode tamper protection.
A local Administrator can always eventually defeat every control below --
stop the service after first restoring failure-action config, delete the
ACL'd data directory after retaking ownership, or simply uninstall
Windows itself. Closing that gap needs a kernel-mode driver or an
EDR-style protected-process mechanism, both explicitly out of scope for
this milestone. Every mechanism here raises the bar against a casual or
unprivileged attempt; none of it is a promise against a determined local
admin, and the console/README should never be read as claiming otherwise.

### Service failure-action recovery

`install.ps1` configures Windows Service Recovery on `EndpointDLPAgent`
with `sc.exe failure ... actions= restart/5000` and, critically,
`sc.exe failureflag $ServiceName 1`. By default Windows recovery actions
only fire on a genuine crash; `failureflag 1` broadens that to fire on
*any* stop, including an intentional `sc stop`/`Stop-Service` -- the
actual attack this defends against.

That flag alone isn't sufficient, though: a .NET Worker Service's normal
`StopAsync` reports a clean `SERVICE_STOPPED` with exit code 0 on any
stop request, which the SCM treats as a successful stop, not a failure --
so `failureflag 1` never actually triggered on a plain `Stop-Service` in
testing. The fix is in `Worker.cs`: `StopAsync` is overridden to check
for an `authorized-stop.marker` file in `%ProgramData%\EndpointDLP`. If
present, it's deleted and the shutdown proceeds normally. If absent, the
stop is refused via `Environment.Exit(1)` -- a crash-style exit that the
SCM does treat as a failure, so Service Recovery actually restarts the
service. Two callers are expected to stop the service on purpose, and
both write the marker first: `uninstall.ps1` (after verifying its
uninstall token) and `RemoteCommandWorker.ExecuteRestartAgent`'s detached
helper (before its own `sc stop`).

Operators stop it on purpose through the same markers:
`agent/tools/AgentServiceLifecycle.ps1` (used by `install.ps1` for an
in-place upgrade, run with no arguments, and by
`agent/tools/Restart-Agent.ps1`) writes `authorized-stop.marker` and
`expected-restart.marker`, turns Service Recovery off only while the
service is meant to be down, turns it back on before starting, waits
until the agent consumes `expected-restart.marker`, and removes any
marker the agent did not consume so none is left to excuse a later,
unauthorized stop. A bare `Restart-Service` is (correctly) reported as
tampering. See `docs/network-monitoring.md`, "Upgrade and restart paths".

### ACL lockdown on %ProgramData%\EndpointDLP

`install.ps1` strips inherited permissions on the agent's data directory
(config/token/policy cache/logs) and grants full control only to SYSTEM
and local Administrators; everyone else gets read+execute, so logs stay
inspectable but nothing is writable or deletable by a non-admin user.
This protects against, for example, a non-admin deleting `policy.json`
to force the agent to lose its cached enforcement state, or reading
`config.json` to steal the endpoint's API token.

### Uninstall-token mechanism (uninstall_tokens)

`uninstall.ps1` now requires a per-endpoint, single-use, 1-hour-expiry
token generated by an admin from the console's Endpoints page --
modeled on CrowdStrike Falcon's maintenance-token pattern: cloud-
verified against the manager rather than a static offline secret
embedded in the script, which would just be a value to extract and
replay. `POST /api/endpoints/:id/uninstall-token` (admin/super_admin
only) generates the token, stores only its hash, and returns the
plaintext exactly once. `POST /api/agents/uninstall-token/verify`
authenticates as the calling endpoint (via its own existing agent API
token) and confirms the presented token was issued for that specific
machine, not just that it's valid text.

Going beyond the reference pattern: an alert fires on token
**generation**, not only on use. CrowdStrike's own flow is silent until
someone checks the console, meaning a single compromised or careless
admin account could quietly generate and use a token unnoticed. Here,
every other admin sees "an uninstall token was generated for
`<endpoint>`" in the Alert Center in near real time, before the uninstall
even runs.

Once verified, `uninstall.ps1` explicitly disables failure-action
recovery (`sc.exe failure ... reset= 0 actions=` and `failureflag 0`)
and writes the authorized-stop marker before stopping the service --
otherwise the very protection above would fight the authorized removal
it was never meant to block. It also unconditionally unblocks USB mass
storage before touching the service, so an uninstalled agent never
leaves a machine with USB storage disabled and nothing managing it.

### Tamper-attempt alerting

`Worker.cs`'s `CheckForUnexpectedRestartAsync` runs at every startup and
distinguishes three cases using an `expected-restart.marker` file (written
by `ExecuteRestartAgent` before its helper stops the service) plus OS
uptime:

- **Marker present** -- a sanctioned `restart_agent` remote command.
  Expected, no alert.
- **No marker, OS uptime under 3 minutes** -- the whole machine just
  rebooted, not just this service. Expected, no alert.
- **No marker, OS uptime over 3 minutes** -- the service came back with
  no sanctioned reason and the OS didn't just boot. This is exactly what
  happens when Service Recovery brings the service back after an
  unauthorized stop was refused by the `StopAsync` guard above. Reported
  to the manager via `POST /api/agents/tamper-alert`, which writes
  directly to `alerts` (severity `critical`) -- not to `incidents`, since
  tamper detection isn't a DLP policy violation in the same sense as
  USB/print/upload events.

### Secure communications audit

Conducted against the agent's actual HTTP client code and the manager's
routes, not assumed:

- **HTTPS enforcement**: real, not just a warning. `Program.cs` checks
  the actual configured `ManagerUrl` scheme at startup and throws unless
  it's HTTPS, loopback (localhost, for local dev), or the operator has
  explicitly passed `--Agent:AllowInsecureHttp=true` (surfaced as
  `-AllowInsecureHttp` in `install.ps1`, with an explicit on-screen
  warning that the bearer token will travel in cleartext). This is a
  deliberate lab/testing escape hatch, never intended for production
  use against an HTTP manager.
- **Certificate validation**: untouched, default .NET validation.
  Grepped the full codebase for `ServerCertificateValidationCallback`,
  `ServicePointManager`, and common bypass patterns
  (`TrustAllCerts`/`InsecureSkipVerify`) -- none found. The agent's
  `HttpClient` is registered via plain
  `builder.Services.AddHttpClient<ManagerApiClient>()` with no custom
  `HttpMessageHandler` attached, so no cert-pinning-removal or bypass
  exists anywhere in the request pipeline. This also means there's no
  certificate pinning either -- standard validation only, worth stating
  plainly rather than implying something stronger than it is.
- **Plaintext token logging**: none found. Grepped for every log call
  referencing a token; the only match is a 401-rejection notice in
  `Worker.cs` ("Manager rejected our API token (401). Re-registering."),
  which reports the *event*, never the token value itself.

### Verifying it's working

1. Install the agent on a test VM and confirm `sc.exe qfailureflag
   EndpointDLPAgent` reports `TRUE`.
2. With the service `Running`, run `Stop-Service -Name EndpointDLPAgent`
   directly (simulating an unauthorized stop, no token involved).
   Confirm the service returns to `Running` on its own within ~10
   seconds, and that a `tamper_attempt` alert (severity critical)
   appears in the console's Alert Center.
3. Generate an uninstall token from the Endpoints page. Confirm an
   `uninstall_token_generated` alert (severity warning) appears
   immediately, before the token is ever used.
4. Run `uninstall.ps1` with that token. Confirm it verifies, the service
   is actually removed (`Get-Service` errors, service no longer in
   `sc.exe query`), USB storage remains/becomes unblocked, and **no**
   `tamper_attempt` alert fires for this stop (it was authorized).
5. Reinstall, then trigger `restart_agent` from the console. Confirm the
   service restarts cleanly and, again, **no** `tamper_attempt` alert
   fires.
6. Confirm `%ProgramData%\EndpointDLP` is inaccessible for write/delete
   from a non-admin account (`icacls` should show only SYSTEM and
   Administrators with full control).

## 12. Automatic agent updates and notification system

Two independent additions, spec sections Q (agent auto-update) and O
(notifications), migrations `0016_agent_updates.sql` and
`0017_notifications.sql`.

**Status as of this branch:** fully implemented and tested end-to-end,
including live testing against a real Supabase project, real third-party
providers (Gmail SMTP, Mailtrap, a live Slack incoming webhook), and a
real `dotnet build`/`dotnet run` of the agent. See
`VERIFICATION-round3-updates-notifications.md` for the full testing
writeup, including every real bug found and fixed along the way. Short
version: the manager-side build signing/upload/staged-targeting pipeline,
the agent-side installer (`UpdateWorker.cs`), the notification delivery
system (Part B, including the desktop browser toast), and the console UI
(**Update Notification** tab) are all implemented, wired together, and
confirmed working live -- not just reviewed. The real binary-swap
proof-of-concept was deliberately not built this round due to time --
see "Known limitations."

### What's built vs. planned

| Piece | Status |
|---|---|
| `agent_builds` / `agent_update_status` schema, staged targeting (all/device/group), widen-rollout | Done -- tested live via UI and `scripts/test-round3.js` |
| Ed25519 build signing at upload (`lib/updateSigning.js`) | Done -- signing/verification round-trip tested in isolation, and confirmed again live via a real agent's `verified OK` log line |
| `POST /api/agent-builds` (admin upload), `PATCH /api/agent-builds/:id` (widen) | Done -- tested live via UI |
| `GET /api/agents/update-check`, `POST /api/agents/updates/:buildId/status` | Done -- tested live via `scripts/test-round3.js` (10/10) and a real running agent |
| Agent-side `UpdateWorker.cs` (poll / verify / install) | Done -- `dotnet build` succeeds, `dotnet run` confirmed live: real download, real hash check, real Ed25519 verification against a real build, simulated install completes |
| `notification_channels` / `notification_rules` schema | Done |
| Notification Settings page, actual send logic (`lib/notifier.js`) | Done -- real email (SMTP, both Mailtrap and Gmail) and real webhook sends (a live Slack incoming webhook) confirmed via the UI's "Send test" button and via a real end-to-end alert trigger |
| Desktop notification (`DesktopNotifier.jsx`, browser `Notification()` toast) | Done -- confirmed working live; admin/super_admin only, same boundary as the rest of notification config |
| Manager console UI (**Update Notification** tab): build upload/widen/rollout-status, channel config, alert routing | Done -- tested live via UI |

### Agent build signing and upload

Admin uploads a version-tagged build (`POST /api/agent-builds`,
multipart) with an optional target scope -- the same `all` / `device` /
`group` shape policy targeting already uses. The server hashes the
binary (SHA-256), signs that hash with an Ed25519 private key, and
stores the binary in Supabase Storage (bucket `agent-builds`) alongside
the hash, signature, and target scope in `agent_builds`.

The private key never leaves the server process. The matching public key
is meant to be baked into the agent's own config
(`agent/appsettings.json` -> `Agent:UpdatePublicKeyPem`) rather than
fetched at runtime -- an agent that asked the server which key to trust
would have no real trust boundary, since a compromised server could just
hand back its own key.

Generate the signing keypair once per deployment, not once per team
member (see "Setup" below):
```
node manager/server/scripts/generate-update-signing-key.js
```


### Staged rollout targeting

A build's `target_type`/`target_id` reuses policies' exact targeting
shape. On upload, the server resolves which endpoints that scope
currently covers and seeds one `pending` row per endpoint in
`agent_update_status` -- this is what powers rollout-progress reporting
(`GET /api/agent-builds/:id/rollout-status`, counts by status) once the
agent side exists to actually report status.

### Update check (agent-facing)

`GET /api/agents/update-check?current_version=X.Y.Z` returns the newest
build that targets the calling endpoint (fleet-wide, its specific device
id, or its group) and is newer than the version it reports, with a
5-minute signed download URL. Returns `{ "update_available": false }` if
nothing qualifies. Read-only -- it never writes to `agent_update_status`;
that only happens once an agent actually reports progress via the status
endpoint below, so a poll that never proceeds to install leaves no
dangling row behind.

### Update status reporting (agent-facing)

`POST /api/agents/updates/:buildId/status` with `{ status,
error_message? }`, `status` one of `downloading` / `verifying` /
`installed` / `failed` / `rolled_back`. Upserts rather than requiring the
row to already exist, unlike the sibling `POST /commands/:id/ack`
pattern from section 10 -- an endpoint that joined a targeted group after
the build was uploaded won't have a seeded row yet, so its first status
report is what creates one.

### Agent-side install (`UpdateWorker.cs`)

Implemented approach: **hybrid**. `UpdateWorker` polls
`GET /api/agents/update-check` on `Agent:UpdateCheckIntervalSeconds`
(default daily, 300s floor). What's real: the download, the SHA-256 hash
check, and Ed25519 signature verification -- a build that fails either
check is refused outright, full stop, exactly like a real installer
would refuse it. The Ed25519 verification (`BouncyCastle.Cryptography` --
.NET has no built-in Ed25519 support) hand-extracts the raw 32-byte
public key from its SPKI PEM using the fixed 12-byte DER prefix rather
than trusting a parser's Ed25519 support, since this is the one piece of
the whole feature that must not be subtly wrong.

What's simulated: the actual binary swap. A real self-updater would hand
the verified bytes to a separate updater/relauncher process at this point
(this running process can't safely replace its own executable) and only
report `installed` after that process confirms the new binary started
and passed a post-start health check. `UpdateWorker` doesn't do that --
it logs what it would do and advances a locally-persisted
`InstalledVersion` on the agent's identity file (`AgentIdentity`, falls
back to `UpdateWorker.BuildVersion` -- the agent's actual compiled
version, kept in the csproj's `<Version>` -- until the first simulated
update ever runs). Chosen over a fully real self-updater for v1 because
the security-critical parts -- signing, verification, staged targeting --
are what the task spec explicitly warned not to implement casually, and
those are fully real either way; the binary-swap mechanics are a
separate, lower-stakes concern better demonstrated by a small standalone
proof-of-concept than bet on in a live demo of a self-replacing Windows
service. That PoC is not yet built.

**Build-verified and run-tested live**: `dotnet build` succeeds cleanly
(confirmed on a real Windows machine, `net8.0-windows`,
`BouncyCastle.Cryptography` restores and compiles with no issues).
Running it live against the real manager (isolated to just `UpdateWorker`
in `Program.cs` for the test -- the other five hosted services were
temporarily commented out so file/browser/enforcement workers didn't run
during the test) produced exactly the expected sequence against a real
uploaded build: `Update available: 1.2.0 (current: 1.0.0)` ->
`Build <id> verified OK (hash + Ed25519 signature both check out)` ->
`Simulating install of build <id> (v1.2.0)` -> `Simulated install of
1.2.0 complete`. That `verified OK` line is the one that matters most --
real compiled code, real downloaded bytes, real SHA-256 recomputation,
real Ed25519 signature check against the real baked-in public key, and
it passed. See `VERIFICATION-round3-updates-notifications.md` for the
full log excerpt.

### Notification system (Part B)

Design decision worth recording: `alerts` (round 2) is realtime-published,
but gets written from three different places -- two Postgres trigger
functions plus `offlineSweeper.js`'s raw insert -- not just
`lib/alerts.js`'s `createAlert()`, which only `policies.js` actually
calls. Hooking notification delivery into `createAlert()` alone would
silently miss 2 of the 3 alert-creation paths, including incident-
triggered alerts. Fix: a single `lib/notifier.js` subscribing to
`postgres_changes` on `public.alerts` INSERT, dispatching to whichever
channels `notification_rules` maps that alert's `type` to -- catches
every alert regardless of which of the three paths created it. Confirmed
live: server startup logs `[notifier] subscribed to alerts INSERT for
notification dispatch.` against the real Supabase project, and an alert
inserted directly via SQL (bypassing `createAlert()` entirely) still
triggered a real notification -- proving the design goal, not just the
mechanism.

Channels: desktop (real browser `Notification()` toast, see its own
subsection below), email (SMTP via `nodemailer`), generic webhook
(covers Slack/Teams via their own incoming-webhook URLs -- no
provider-specific integration built). `notification_channels.config` is
stored as plaintext JSON for v1, since nodemailer needs the SMTP
password in plaintext and there's no encryption-at-rest helper in this
codebase yet -- mitigated by restricting read access to admin/super_admin
only (tighter than every other table in this schema), not by encryption.

**Confirmed live**, via the Settings page's "Send test" button (which
calls the exact same `sendToChannel` a real alert dispatch uses, not a
mock) *and* via a real end-to-end trigger (editing a policy -> a real
email and a real Slack message both arrived within seconds, no manual
"test" button involved) against two real SMTP providers and a live Slack
webhook:

- **Mailtrap** (sandbox -- catches mail without delivering it anywhere
  real, the safe default for repeated testing)
- **Gmail** (`smtp.gmail.com`, port `587`, TLS on) -- Gmail rejects a
  normal account password for SMTP; it needs a 16-character **App
  Password** instead (Google Account -> Security -> 2-Step Verification
  -> App passwords), not the regular login password. Worth a heads-up to
  whoever the "to" address belongs to first -- the email lands as a
  fairly generic system alert with no context.
- **Slack** (Slack workspace -> a channel -> Add apps -> "Incoming
  Webhooks" -> copy the URL it gives you straight into the webhook
  channel's URL field) -- confirmed a real message actually posts into a
  real Slack channel, not just that webhook.site received the POST.

Two real bugs found via this testing (see
`VERIFICATION-round3-updates-notifications.md` for the full writeup):
the webhook payload initially had no top-level `text` field, which Slack
silently requires to render anything at all; and SMTP credentials
copy-pasted from a provider's dashboard table can carry an invisible
trailing space/newline that makes auth fail with a generic "invalid
credentials" error even though the value looks completely correct --
both fixed (a `text` field added; SMTP credentials now trimmed before
use).

### Desktop notifications (`DesktopNotifier.jsx`)

Fires a real browser `Notification()` toast for any newly-arrived alert
whose type has an enabled desktop rule. Mounted in the persistent header
(`App.jsx`), alongside `AlertCenter` -- both use the realtime
`useAlerts()` subscription, but as two independent channels (each caller
gets its own, per that hook's own established pattern), since firing
toasts is a distinct concern from the bell UI.

**Admin/super_admin only** -- unlike `AlertCenter` itself, which stays
visible to every role on purpose (alerts are read_only+), the toast side
effect is gated behind the same `NOTIFICATIONS_ROLES` boundary as the
rest of notification config. This was a real gap caught during testing,
not part of the original design -- it rendered for every role until
that was noticed and fixed.

**The browser's own notification permission is a real, easy-to-hit
snag** worth documenting plainly: most browsers default new sites to
"ask" or even have notifications globally disabled at the OS level, and
if a browser or OS setting has notifications turned off entirely, no
in-app "Enable desktop alerts" click can override that -- the browser
never even shows its own permission prompt. If clicking "Enable desktop
alerts" doesn't produce a toast, check the browser's own site settings
(and Windows' own Focus Assist / notification settings) before assuming
the code is broken. Confirmed working in practice once permission was
actually granted at the OS level.

Deliberately does not retroactively fire toasts for alerts that arrived
while permission was still unasked -- granting permission later never
triggers a surprise burst of "old" notifications, an alert simply
missed during that window stays missed.

### Setup

1. Generate the signing keypair
   (`node manager/server/scripts/generate-update-signing-key.js`) --
   once for the whole team/deployment, not per person. A build signed
   with one keypair won't verify against a different keypair's public
   half.
2. Private key -> `manager/server/.env` as
   `AGENT_UPDATE_SIGNING_PRIVATE_KEY` (already gitignored). Public key ->
   `agent/appsettings.json` as `Agent:UpdatePublicKeyPem`, pasted in
   exactly as printed (including the `BEGIN`/`END` lines) --
   `UpdateWorker.VerifyBuild` checks it's a standard 44-byte Ed25519 SPKI
   key and refuses every update if it isn't set or doesn't parse.
3. In the Supabase dashboard, create a **Storage** bucket named
   `agent-builds` (private, not public). `POST /api/agent-builds`
   assumes it already exists and does not create it.
4. `npm install` in `manager/server` (adds `multer`, used for the
   multipart build upload).
5. `dotnet restore` in `agent` (adds `BouncyCastle.Cryptography`, used
   for Ed25519 verification -- confirmed restoring and building clean).
6. `npm install` in `manager/frontend` (adds `lucide-react`, used for
   channel-type icons on the Settings page).

### Verifying it's working

Everything below is confirmed, not aspirational -- see
`VERIFICATION-round3-updates-notifications.md` for the full writeup,
including two real bugs found and fixed along the way.

**Automated (`manager/server/scripts/test-round3.js`)**: registers a throwaway
test agent via a real enrollment code, uploads a real build, and walks
the full sequence `UpdateWorker.cs` follows -- checking for an update,
downloading it, recomputing the SHA-256 itself rather than trusting the
response, reporting status through to `installed`, and confirming the
rollout view reflects it. Run with:
```
cd manager/server
ADMIN_JWT=<a real admin session token, from DevTools> node scripts/test-round3.js
```
Last confirmed run: **10/10 checks passing** against the real Supabase
project.

**Manual, via the Manager UI (Update Notification tab)**:
- Build upload (targeting a specific endpoint, then "all"), duplicate-
  version rejection, rollout-status bar, and widen-rollout -- all
  confirmed working via the UI. (The specific "widening never resets an
  already-`installed` endpoint back to `pending`" behavior is backed by
  the backend logic's design, per the "PATCH /api/agent-builds/:id"
  route -- it wasn't separately, explicitly re-verified as its own test
  case during this pass, worth doing if that guarantee matters for the
  demo.)
- Notification channel creation (email + webhook), the "Send test"
  button (confirmed real sends via Mailtrap, Gmail SMTP, and a live
  Slack incoming webhook), alert routing, and the real end-to-end
  trigger path (editing a policy -> a real email and a real Slack
  message both arrived, no test button involved -- this is the one that
  actually proves the realtime-subscription design, not just that a
  channel can send) -- all confirmed working.
- Desktop notifications: a real browser toast confirmed firing for a
  live alert, admin/super_admin-only rendering confirmed, and the
  browser-permission requirement confirmed as a real (not hypothetical)
  point of friction during testing -- see its own section above.

**Agent-side, real `dotnet build` + `dotnet run`** against the real
manager: confirmed `Build succeeded`, and a live run produced the exact
expected `verified OK` -> `Simulating install` -> `Simulated install ...
complete` sequence against a real uploaded build. See the "Agent-side
install" section above for the log excerpt.

### Known limitations

- The binary swap itself is simulated, not real, even though verification
  and the rest of the pipeline are confirmed working -- `UpdateWorker`
  never actually replaces its own running executable, only advances a
  locally-persisted "installed version" record. Rollback is not
  implemented -- `rolled_back` is a reserved status value not yet
  triggered by any code path. A genuine rollback would require a real
  binary-swap/updater/restart architecture with post-install health
  checking, which is not yet built.
- SMS delivery is explicitly deferred (needs a paid SMS provider) -- not
  planned for this milestone at all, not just "not yet implemented."
- Provider-specific Slack/Teams bot integrations are out of scope --
  generic webhook only; Slack/Teams work by pointing their own
  incoming-webhook URL at the generic webhook config (confirmed working
  against a real Slack webhook).
- `notification_channels.config` (which can include an SMTP password) is
  stored as plaintext -- mitigated by admin+-only RLS read access and
  service-role-only writes, not by encryption. Revisit before any real
  production use.

## 13. Event encryption (at-rest protection for local agent state)

Every file the agent persists to `%ProgramData%\EndpointDLP` -- the API
token in `config.json`, the cached policy (including any admin-authored
PII-discovery custom regex/keyword rules) in `policy.json`, and all four
offline-buffer queues (`file-events-queue.jsonl`,
`print-events-queue.jsonl`, `browser-upload-events-queue.jsonl`,
`pii-scan-events-queue.jsonl`) -- is now encrypted at rest using Windows
DPAPI (`System.Security.Cryptography.ProtectedData`). This directly closes
a gap section 11 already named explicitly: its ACL lockdown grants
"Everyone" read+execute on this whole directory so logs stay inspectable,
which also meant a non-admin local user could already read `config.json`
and lift the endpoint's API token in plaintext. That's no longer true.

### Threat model and what this does NOT guarantee

Encryption at rest protects data **while it sits on disk**. It does not
protect data once it has been decrypted into process memory -- for as
long as the running agent holds a token, a cached policy, or a queued
event in memory (which it must, to actually use it), a process-memory
dump, an attached debugger, or a kernel-mode/LSASS-level attacker can
still read it. This is a limitation of what encryption-at-rest can ever
promise, not a shortcoming specific to this implementation.

Within that scope, the actual guarantee is: a non-admin local user (or a
compromised low-privilege process), who can already read every file in
this directory under section 11's ACLs, can no longer make sense of the
API token, the cached policy content, or queued event content just by
reading the raw bytes off disk. A local Administrator (or anyone who can
get code running as SYSTEM) still can decrypt this data -- deliberately
the same ceiling section 11 already states for the ACL lockdown itself
("this raises the bar against a non-admin user... not against someone who
already has full local admin rights"). This is not a new gap; it's
consistency with the ceiling this agent's self-protection design already
accepted.

### DPAPI scope: `CurrentUser`, not `LocalMachine`

This is the one choice worth calling out explicitly, because the more
commonly-reached-for option here would have been the wrong one for this
codebase. `DataProtectionScope.LocalMachine` derives its key from
machine-wide secrets *not* tied to any specific Windows account -- any
locally authenticated process on the machine, admin or not, can decrypt
`LocalMachine`-scoped data. It protects only against moving the file to a
*different* machine, not against a different account on the *same*
machine -- which, given section 11's Everyone:read+execute ACL, would
have made this feature a no-op against the exact threat it exists to
close.

The agent always runs as a single, fixed account -- `LocalSystem` (a
plain `New-Service` with no `-Credential`; see `install.ps1`). So this
uses `DataProtectionScope.CurrentUser` instead, which for `LocalSystem`
resolves to its own dedicated DPAPI key store
(`%SystemRoot%\System32\Microsoft\Protect\S-1-5-18\`), itself restricted
to SYSTEM/Administrators by the OS. A non-admin user who can read the raw
ciphertext still cannot decrypt it, without a way to run code as SYSTEM
or a local admin -- matching section 11's stated ceiling instead of
silently weakening it. See `agent/Security/DpapiEncryptionService.cs`'s
header comment for the full reasoning.

### How keys are protected

There is no Aegis-DLP-managed key file anywhere -- no `encryption.key`,
no `master.key`, nothing under `ProgramData`. DPAPI derives its key from
Windows' own per-account secrets and never exposes it to application
code; the agent never generates, sees, or stores a raw AES key. If the
machine is re-imaged, the OS is reinstalled, or `ProgramData` is copied to
a different machine, SYSTEM's `CurrentUser`-scope DPAPI key does not
travel with it -- the copied files become permanently undecryptable
there (`ProtectedData` throws, surfaced as `SecureStorageException`).
That's intentional: it prevents offline extraction of a stolen
`ProgramData` folder. A genuine machine migration needs a fresh
registration (a new API token issued to the new machine), the same as it
already did before this feature existed.

### Architecture

`agent/Security/IEncryptionService.cs` + `DpapiEncryptionService.cs`
wrap `ProtectedData.Protect`/`Unprotect` -- the only place in the agent
that touches DPAPI directly. `agent/Security/ISecureFileStore.cs` +
`DpapiSecureFileStore.cs` sit on top of it and own a small versioned
envelope format (`AEGISENC` magic + version byte + length-prefixed
DPAPI payload), atomic temp-file-then-rename writes, and
plaintext-to-encrypted migration. `ConfigStore`, `PolicyStore`,
`FileEventQueue`, `PrintEventQueue`, `BrowserUploadEventQueue`, and
`PiiScanEventQueue` consume these through constructor injection (wired
in `Program.cs`) -- none of them call DPAPI directly, and none of their
public method signatures (`Load`/`Save`/`Enqueue`/`PeekBatch`/
`RemoveFlushed`/`Count`) changed, so every existing caller
(`FileActivityWatcher`, `WindowsPrintEnforcer`, `BrowserUploadDetector`,
`Worker`, `PolicyWorker`) needed no changes at all.

The four queue files use one self-contained encrypted envelope **per
line**, not one envelope for the whole file -- encrypting a whole
JSONL queue on every single append would turn an O(1) enqueue into an
O(n) decrypt-append-re-encrypt round trip, and a burst of N file events
into O(n^2) total work. `RemoveFlushed`'s rewrite also never decrypts
the lines it keeps; it only drops the first *N* already-encrypted lines
and rewrites the rest as-is.

### Migration

An existing installation's plaintext `config.json`/`policy.json`/queue
files are migrated automatically and lazily, on first touch after
upgrading to this version -- no manual step, no separate migration
command. `config.json` is field-level: the legacy plaintext `ApiToken`
field is read once, then immediately re-saved with an encrypted
`ApiTokenEncrypted` field instead (the plaintext field is never written
again). `policy.json` and the four queue files are migrated whole-file/
whole-queue: the entire plaintext content is encrypted and the file is
atomically replaced. In every case, the original plaintext is read into
memory, the encrypted replacement is fully built there, and only *then*
is the file atomically replaced (write-to-temp, flush, rename) -- if
encryption fails partway through (e.g. a transient DPAPI problem), the
original file is left completely untouched and the failure is logged;
migration is simply retried on the next call. No queued event or cached
policy field is ever lost to a failed migration.

For a queue, until its migration has succeeded, new events are still
appended (encrypted) but nothing is read or uploaded from it: its
remaining plaintext lines aren't decryptable yet, and reading them would
wrongly treat them as corrupt. Once migration succeeds, the whole
backlog flushes normally. Migration encrypts only the legacy plaintext
(JSON) lines and carries already-encrypted lines over unchanged, so a
file that picked up encrypted appends during a failed migration is never
double-encrypted.

### Failure behavior

There is no plaintext fallback anywhere in this feature. If encryption
fails, the write fails loudly (throws) rather than persisting anything
unencrypted -- callers preserve whatever they already had (the previous
on-disk file, or nothing) rather than writing a broken/insecure
replacement. If decryption fails (corrupted, tampered, or produced under
a different machine/account), a whole-file read (`config.json`/
`policy.json`) is treated the same way a corrupt file already was before
this feature existed -- logged and treated as "not registered" /
"no cached policy," never as a garbled token or a best-effort partial
policy.

A corrupt or undecryptable line in a queue file (a crash-truncated last
line, tampering, or ciphertext from a different DPAPI key after a
re-image) is never fatal and never silently deleted. On the next read it
is moved, byte-for-byte and still encrypted, into
`<queue>.jsonl.quarantine` next to the queue, with a warning logged
(count only, never content). That keeps each uploaded batch aligned with
the lines `RemoveFlushed` deletes, so there are no duplicate re-sends,
and an unreadable head-of-queue can't stall the queue forever. After a
crash-truncated append, the next append starts on a fresh line rather
than fusing onto the fragment.

Failing to *record* an event never blocks *enforcement*: for example,
`WindowsPrintEnforcer` still blocks every remaining job in a
notification if queueing one of them fails.

### Recovery

A crash between writing a temp file and the atomic rename that replaces
the real file with it leaves an orphaned `*.tmp` file, never a
half-written real file -- `DpapiSecureFileStore.CleanupStaleTempFiles`
deletes any leftover `*.tmp` files under `%ProgramData%\EndpointDLP` once
at agent startup (`Program.cs`), before the host is built.

### Limitations

- `*.quarantine` files are never pruned automatically. They only ever
  hold unreadable lines, so they stay small in practice, but an admin
  should inspect or delete them if the log warns about one.
- Scoped to this agent's own local storage. `notification_channels.config`
  (which can hold an SMTP password) on the **manager** side remains
  plaintext, mitigated only by RLS -- see the note directly above this
  section; that's a separate, not-yet-addressed gap in a different part
  of this system.
- No protection against a local Administrator/SYSTEM-level attacker --
  see "Threat model" above; this was never the goal.
- No protection for data already decrypted into the running agent's
  memory -- see "Threat model" above.
- A machine re-image/OS reinstall makes any previously-encrypted
  `ProgramData` content permanently undecryptable (by design -- see "How
  keys are protected"); the agent simply re-registers and starts fresh
  queues/cache, the same recovery path it already had for a missing
  `config.json`.

### Uninstall with an encrypted token

`uninstall.ps1` authenticates to the manager with the endpoint's API
token. Once `config.json` holds `ApiTokenEncrypted`, an Administrator's
PowerShell session can't decrypt it directly (it's protected under
SYSTEM's DPAPI key). So the script registers a one-shot scheduled task
running as SYSTEM, which decrypts the token, makes the same `verify`
call, and writes back only ok/failed plus a reason. The decrypted token
never leaves that SYSTEM process. The task's script is passed inline via
`-EncodedCommand`, so there is no file on disk to tamper with; the
result file name contains a random nonce; and both the task and the
result file are removed afterwards. A legacy `config.json` that still
has a plaintext `ApiToken` is verified directly, as before.

### Local storage audit

Every file the agent writes under `%ProgramData%\EndpointDLP`:

| File / storage | Sensitive? | Decision | Reason |
|---|---|---|---|
| `config.json` -> `ApiTokenEncrypted` | Yes (bearer credential) | Encrypted (field-level) | The API token is the only secret in the file. |
| `config.json` -> `DeviceGuid`, `EndpointId`, `InstalledVersion` | No | Plaintext | Identifiers, not secrets; knowing them grants nothing without the token. Kept readable for debugging. |
| `policy.json` | Yes (detection logic, custom PII regex/keywords) | Encrypted (whole file) | Reveals exactly what the endpoint watches for, which helps someone evade it. |
| `file-events-queue.jsonl` | Yes (user file paths/names) | Encrypted (per line) | Paths and names can disclose clients, projects, or document subjects. |
| `print-events-queue.jsonl` | Yes (document names, users, printers) | Encrypted (per line) | Same reasoning as file events. |
| `browser-upload-events-queue.jsonl` | Yes (selected file paths, destination domains) | Encrypted (per line) | Security incident data. |
| `pii-scan-events-queue.jsonl` | Yes (PII detection results per file) | Encrypted (per line) | PII discovery findings. |
| `*.jsonl.quarantine` | Yes (unreadable queue lines) | Kept as-is (still ciphertext) | Never decrypted; preserved for recovery or forensics. |
| `logsgent.log` (+ `collect_logs` zips) | Low (operational messages; paths only on errors and PII-detection counts, never matched values or tokens) | Plaintext | Ordinary diagnostic log, kept readable by design (section 11). No event payloads, tokens, or decrypted content are logged. |
| `expected-restart.marker`, `authorized-stop.marker` | No (timestamp only) | Plaintext | Contains no data. |
| `uninstall-verify-<nonce>.json` (transient) | No (ok/failed + reason) | Plaintext, deleted immediately | Never contains the token. |

## Audit logs

Every meaningful **human admin action** in the console is recorded: who
did it (from the verified bearer token, never the request body), when,
what action, what it targeted, a before/after value snapshot, and the
caller's IP. This is about people using the console -- agent-side actions
(policy application, enforcement events) are deliberately not recorded
here; those are already covered by the incident/event system (section 9).

### What's recorded, and where

- **Table**: `audit_logs` (migration `0015_audit_logs.sql`): `actor_id`
  (FK to `profiles`, `ON DELETE SET NULL`), `actor_email`
  (denormalized, so the trail survives even if a user is later removed),
  `action` (`endpoint.rename`/`endpoint.remove`,
  `group.create`/`group.rename`/`group.remove`,
  `policy.create`/`policy.update`/`policy.delete`,
  `user.role_change`, `enrollment_code.generate`,
  `incident.update`, `alert.acknowledge`), `target_type`/`target_id`,
  `old_value`/`new_value` (full jsonb row snapshots -- null for
  creates/deletes respectively), `ip_address`, `created_at`.
- **Helper**: `manager/server/src/lib/auditLog.js` -- one function,
  `logAuditAction(req, {...})`, called at the end of every successful
  admin write. Never throws: a failed audit insert is logged and the
  caller's write still succeeds (same discipline as `createAlert` in
  `lib/alerts.js`). Call sites snapshot the affected row before the write
  and pass it alongside the post-write row, so the diff is real before/
  after state, not reconstructed from the request.

### What's logged, per route

Every admin-facing write route from the prior milestones records its
action (see "Manager API" below for `GET /api/audit-logs` itself):

| Route | Action | old/new captured |
|---|---|---|
| `PATCH /api/endpoints/:id` | `endpoint.rename` | full endpoint row before/after (covers rename and/or regroup) |
| `DELETE /api/endpoints/:id` | `endpoint.remove` | endpoint row (new = null) |
| `POST /api/groups` | `group.create` | created group row |
| `PATCH /api/groups/:id` | `group.rename` | group row before/after |
| `DELETE /api/groups/:id` | `group.remove` | group row (new = null) |
| `POST /api/policies` | `policy.create` | created policy row (full object, extensions included) |
| `PATCH /api/policies/:id` | `policy.update` | full policy row before/after |
| `DELETE /api/policies/:id` | `policy.delete` | policy row (new = null) |
| `POST /api/enrollment-codes` | `enrollment_code.generate` | the generated code + expiry |
| `PATCH /api/users/:id/role` | `user.role_change` | profile row before/after (old -> new role) |
| `PATCH /api/incidents/:id` | `incident.update` | incident row before/after (status/note/resolved_by) |
| `POST /api/alerts/:id/ack` | `alert.acknowledge` | alert row before/after |

### Access model

- **Read**: `admin`/`auditor`/`super_admin` only -- the same role gate as
  login history, enforced both at the RLS layer (migration 0015's
  read policy, MFA-aware via `session_meets_role_requirements()`) and on
  the API route (`requireRole` in `routes/auditLogs.js`).
- **Write**: service-role (Express) only -- no anon/authenticated
  insert/update/delete policies, exactly like `login_history`. An actor
  can only ever record their own actions (identity comes from their
  verified JWT).

### Manager API

- `GET /api/audit-logs?page&pageSize&actor&action&from&to` -- paginated
  (max 200/page), newest-first. `actor` is a case-insensitive partial
  match on `actor_email`; `action` must be one of the valid actions
  above; `from`/`to` bound `created_at`. **Admin/auditor/super_admin
  only.**

### Console

- **Audit Log** page (tab visible to `admin`/`auditor`/`super_admin`, the
  same gating as Login History): filterable/paginated table (time, actor,
  action, target, IP). Click a row to expand the old/new diff -- a
  field-by-field "before / after" table for updates, the full new values
  for creates, and the full old values for deletes (JSON values render
  pretty-printed).

### Limitations / follow-ups

- Reads are not logged -- this records *changes*, not views (an auditor
  wanting to know who *looked* at an incident would need a separate
  access-logging feature).
- `audit_logs` has no retention/pruning yet (same caveat as the
  high-volume event tables).
- The before/after snapshots are captured by the route right around the
  write, not in a database trigger -- two concurrent edits to the same
  row could in theory interleave, which is acceptable for an audit trail
  but worth knowing.
- The generated enrollment code is stored in the audit row's
  `new_value` (and `target_id`) -- single-use and 24h-expiry, and only
  visible to admin/auditor/super_admin, but it is the one secret that
  appears in the trail.

## 13. URL phishing detection (feeds + heuristics + local ML, detection-only)

Policy-gated (`detect_phishing_url`), same "explicitly enabled per
policy/device group, never on by default" principle as every other
enforcement/detection channel in this repo. When the policy is off,
`PhishingUrlDetector` does nothing at all on its tick -- no
foreground-window lookup, no address-bar read, no network call -- not
just "reads happen but nothing gets reported".

**Detection and logging only -- navigation is never blocked.** Nothing in
the agent blocks, redirects or delays a page; a detection is an event, an
incident and (above the policy's risk minimum) an alert.

### Analysis pipeline (migration 0035)

Every URL -- the foreground browser's address bar, and URLs found in
clipboard/on-screen text -- goes through one pipeline,
`agent/Services/PhishingAnalyzer.cs`:

1. **Parse/normalize** (`PhishingUrlParser`): lowercase host, both the
   Unicode and punycode (`xn--`) forms, registrable domain (common
   multi-label suffixes like `co.uk`/`com.pk` and shared-hosting platforms
   like `*.github.io`/`*.web.app` handled), path/query/fragment/port split,
   IPv4/IPv6 hosts, private/local hosts recognised.
2. **Rule checks** (unchanged, each one alone is a detection): the
   **URLhaus** host blocklist, the **PhishTank** feed (new: exact URL, and
   host only where the host belongs to the attacker -- never shared
   platforms or brands' own domains), and `TyposquatHeuristic` (near-miss
   edit distance; brand + credential keyword).
3. **Lexical features** (`PhishingFeatureExtractor`, `lexical-v1`): 48
   deterministic features -- lengths, counts, digit/special ratios,
   subdomain/path depth, entropy, IP/punycode/suspicious-TLD/shared-hosting
   host, non-standard port, userinfo/`@`, redirect parameters, shorteners,
   executable or double-extension downloads, brand mentioned off its own
   domain (in host, subdomain or path), near-brand edit distance, and
   credential/financial/action keyword counts.
4. **Local ML** (`PhishingMlModel`): logistic regression over those
   features, trained offline (`tools/phishing-model/`), shipped as
   `PhishingModel/phishing-url-model.json` with its SHA-256 pinned in the
   build. No network, no external runtime. Missing/corrupt/tampered model
   = no ML score; the rule checks still detect (never "everything safe").
5. **Scores**: `confidence` 0-1 (noisy-OR over the evidence; a feed listing
   alone ~0.97-0.99, a typosquat ~0.65-0.8, ML and lexical indicators add
   to it, a clearly benign ML score damps heuristic-only evidence) and a
   separate `risk_score` 0-100 (confidence x 70 + feed confirmation,
   credential-harvesting, financial, download and repeat signals; never
   above 49 while confidence < 0.5), with bands low 0-24 / medium 25-49 /
   high 50-74 / critical 75-100. Every event carries structured
   `evidence` ({code, weight, detail}, never the URL) explaining why.

A URL is reported when a rule fires (as before), or -- with no rule --
when the classifier's score is above the model's high-precision ML-only
threshold on a public host that isn't a known brand's own domain.
Lexical indicators alone never make a detection. A lower score (from 0.5)
together with a concrete sign in the address is recorded as a low-risk
warning (`ml_suspicious`) that raises no incident.

**Policy settings** (`detect_phishing_url` -> `phishing_config`, all
optional; defaults keep every rule-based detection and alert):
`ml_enabled` (true), `phishtank_enabled` (true), `min_confidence` 0-1
(0: report everything), `min_alert_risk` 0-100 (0: alert on everything;
below it the event is stored without an incident). Validated by the API
and by table checks; delivered in the agent's effective policy.

**PhishTank** is downloaded by the agent every 6h
(`Agent:PhishTankRefreshIntervalSeconds`) while `phishtank_enabled`.
Without a key it uses PhishTank's public, per-IP rate-limited download;
for a fleet set an application key via `Agent:PhishTankAppKey` (e.g.
environment variable `Agent__PhishTankAppKey`) -- never committed, never
logged. Both feeds are cached under `%ProgramData%\EndpointDLP\threat-feeds`
(atomic replace, size-capped download, private/local entries rejected as
poisoned, stale lists still used and marked stale in evidence), so lookups
never wait on the network.

**What is stored.** `phishing_url_events.url` is now redacted on the
agent: scheme, host, port, path and query parameter *names* (values
replaced by `*`); fragment and credentials dropped. Events are idempotent
(`event_id`): a re-sent batch never creates a second incident. Alert
severity follows the risk band (critical -> `critical`, high/medium ->
`warning`, low -> `info`; unscored rows from older agents stay `warning`).

### Email phishing scanning (CEAS-trained, migration 0036)

Off by default (`phishing_config.email_scanning_enabled`): reading mail
content is an explicit admin decision. When on, the agent scans RFC 5322
messages (`.eml`) dropped into its email inbox folder
(`Agent:EmailDropFolder`, default `%ProgramData%\EndpointDLP\email-inbox`).
Aegis has no Outlook/IMAP integration; anything that can export a message
as `.eml` can feed it -- a mail gateway's journaling/BCC export, a "report
phishing" add-in or script, an admin submitting a suspicious mail. Each
message is scanned once and then removed; raw mail is never kept.

`agent/Services/EmailPhishingAnalyzer.cs`, per message:

1. **Parse** (`EmailMessageParser`): headers (RFC 2047 encoded words),
   MIME (multipart, base64, quoted-printable, charsets), plain and HTML
   bodies, HTML link targets with their visible text, hidden-text/forms/
   scripts counts, attachment **metadata only**. Nothing is executed,
   rendered, fetched or opened. Limits: 10 MB per message, 256 KB of headers,
   MIME depth 8, 100 parts, 1M body characters, 50 attachments.
2. **Email classifier** (`EmailMlModel`, `email-lr-*`): logistic regression
   over subject/body/sender/URL features and hashed words, trained on
   **CEAS_08 plus Nazario, SpamAssassin and Enron** (`tools/phishing-model/
   email-model-card.md`). It is a custom model, not the original CEAS
   challenge system. Hash-pinned; if unavailable, scanning continues
   without it.
3. **Every URL in the message** through the browser URL pipeline (URLhaus,
   PhishTank, typosquat, URL classifier).
4. **Deterministic email indicators**: reply-to domain mismatch, display
   name naming a brand off its domain, look-alike sender domain, link text
   showing one domain and going to another, credential requests,
   password-reset and urgency/threat language, hidden text, forms, scripts,
   dangerous and double-extension attachments.
5. **One decision**: the same noisy-OR confidence and the same risk formula
   as browser URLs. It is reported for a URL rule match, a look-alike
   sender, or the email classifier above its threshold **with** a concrete
   phishing indicator. The classifier alone (about 1% false positives on
   independent legitimate mail) never raises an event.

Events go on the existing queue and table (`phishing_url_events`, `source =
'email'`) as a `phishing_email` incident: sender domain, masked subject,
SHA-256 of the Message-ID, scores, evidence, the strongest URL (redacted)
and attachment metadata -- never bodies, recipients or attachment contents.
The same message submitted twice is one event. Settings:
`email_model_enabled`, `email_url_checks_enabled`, `email_min_confidence`,
`email_min_alert_risk`.

**Mail-client integration** (reading an Outlook/IMAP mailbox directly) is
still not implemented; email reaches the agent as `.eml` files in its
inbox folder (above). An earlier, unmerged branch built an interim email
extractor on top of OCR'd screen text; that approach was not reused -- see
"What was investigated but not reused" below.

### Detection targets, and exactly what data each one actually uses

- **Known-bad URL patterns** -- checked against a real, live, continuously-
  updated blocklist: [abuse.ch's URLhaus `text_online` feed](https://urlhaus.abuse.ch/downloads/text_online/)
  (`PhishingBlocklistFeed`), refreshed on a timer (default every 6h,
  `Agent:PhishingBlocklistRefreshIntervalSeconds`), never baked into the
  repo as a static snapshot. Host-level matching, not exact-URL matching
  -- see that class's remarks for the tradeoff this implies.
- **Typosquatted domains** -- a small, explicitly documented heuristic
  (`TyposquatHeuristic`): edit-distance-1-or-2 from a hand-picked list of
  well-known brand domains (catches `paypa1.com`, `gogle.com`), plus a
  second rule for brand-name-plus-suspicious-keyword domains edit
  distance can't catch (`paypal-login.com`). Both rules, their known
  false-positive/false-negative tradeoffs, and the exact brand/keyword
  lists are documented in that class's own comments -- this is a
  heuristic, not a hardened detection guarantee, and it will both miss
  real typosquats of brands not on the list and occasionally flag an
  unrelated legitimate domain that happens to be edit-distance-1 from a
  big brand name.
- **Data source for both of the above:** the browser's current address
  bar, read via the same `BrowserAddressBarReader`/`BrowserProcessMonitor`
  infrastructure `BrowserUploadDetector` already uses (see section 8) --
  sampled on a timer (`Agent:PhishingUrlPollIntervalSeconds`, default
  10s) against whatever browser window is currently in the foreground,
  not triggered by a file-dialog event this time.
- **"Mismatched display-text vs actual link" -- NOT implemented, and not
  simulated.** This was one of the originally-discussed detection
  targets. Reading the address bar only ever reveals the URL actually
  navigated to; it has no visibility into an arbitrary page's anchor
  tags (a link whose visible text says one thing and whose `href` points
  somewhere else). That would require real page-DOM access this agent
  does not have -- a browser-extension-based approach, not a UI-
  Automation one. Explicitly deferred, not quietly dropped.
- **Email sender/attachment patterns** -- implemented for scanned email
  messages (see "Email phishing scanning" above); attachments are judged
  by static metadata only, never opened.

### What was investigated but not reused

An earlier, unmerged branch (`split/phishing-detection`, itself a split
of a much older combined commit) had a fuller-looking implementation:
its own OCR-sourced URL/email extractors, a trained scikit-learn
classifier pair (`ml-models/phishing`, `ml-models/email-phishing`) served
by a standalone Python `phishing-service`, and its own `detections`
table (pre-dating this repo's real `incidents`/`alerts` schema from
section 9). None of it was ported in:

- Its URL/email extraction both depended on OCR'd screen text, which is
  out of scope for this round (and the email side has no replacement
  data source yet regardless -- see above).
- Its persistence layer targeted a schema that predates and doesn't
  connect to the real Round 2 incident pipeline this round writes into
  instead.
- Its ML classifier is real, non-trivial work (real PhishTank/Tranco-
  sourced training data, a documented data-leakage fix), but is a static
  point-in-time snapshot with no wired-in refresh, requires standing up a
  third runtime (a Python microservice) this project doesn't otherwise
  have, and its trained model file alone is 76MB -- a real repo-hygiene
  cost. The current classifier (migration 0035 round) is instead a few-KB
  logistic regression evaluated in-process by the agent, retrained
  reproducibly from documented sources (`tools/phishing-model/`), with its
  hash pinned in the build. Its email model (TF-IDF on CEAS_08, fed from
  OCR'd screen text through that Python service) was used as a reference
  only: the current email classifier is in-process, trained reproducibly on
  CEAS_08 plus three other corpora, and fed real `.eml` messages.
- Its policy-gating pattern (a policy flips an injected singleton boolean
  flag, a worker reads it) *was* reused conceptually -- see
  `PhishingDetectionState`/`PolicyWorker.cs` -- hand-written fresh against
  this agent's current six-hosted-service `Program.cs`, not diffed from
  that branch (whose `Program.cs`/`PolicyWorker.cs` predate several
  milestones this repo now has).

### Schema and incident reporting

`phishing_url_events` (migration `0025_phishing_url_detection.sql`; see its header for why it is not `0021`) is a
new raw event table, same shape/spirit as `print_events`/
`browser_upload_events`: the agent reports what it observed, and an
`AFTER INSERT` trigger converts every row into an `incidents` row
(`source = 'phishing_url'`, `action_taken = 'logged'` -- detection only,
never blocks) plus an `alerts` row, same mechanism section 9 already
established. Unlike `browser_upload_events` (which logs every detection
regardless of confidence tier, and its trigger filters by tier), every
row in `phishing_url_events` already represents a positive match --
`PhishingUrlDetector` only ever enqueues once the blocklist or heuristic
has already flagged the host -- so this migration's conversion trigger
is unconditional, with no confidence-tier filter. Migration 0035 adds the
scores, evidence, `policy_id` and `event_id` columns, the `ml` match type,
risk-band alert severity and the policy's `min_alert_risk` (below it a row
is stored without an incident).

### Verifying it's working

1. Create a `detect_phishing_url` policy (Policies page), initially
   **disabled**, targeting a test endpoint/group.
2. Confirm the agent logs `[POLICY] detect_phishing_url = False.` and
   that browsing to a known-bad URL produces no detection and no
   incident -- the policy being off must mean zero effect, not just
   zero reporting.
3. Enable the policy, confirm the agent logs
   `[POLICY] detect_phishing_url = True.` on its next policy poll.
4. Navigate a monitored browser (Chrome/Edge/Firefox) to a URL whose host
   is currently listed on the real URLhaus feed (or a domain matching
   `TyposquatHeuristic`'s rules, e.g. a throwaway test page at
   `paypa1-example.test` if you control DNS for it) and confirm: the
   agent logs `[PHISHING] Suspicious URL detected (...)`, an incident
   appears on the Incidents page with source "Phishing URL", and a
   corresponding alert appears in the Alert Center.
5. Navigate to a genuinely clean, high-traffic legitimate domain (e.g.
   one from the real Tranco top-domains list, `https://tranco-list.eu/`)
   and confirm no detection/incident is produced.
6. Confirm re-visiting the same flagged host within
   `ReDetectionCooldown` (30 minutes) does not produce a second incident
   -- client-side dedup, not a database constraint.

## 14. Clipboard monitoring and best-effort paste blocking

Watches what users copy for sensitive data and suspicious URLs, and can
block **keyboard** pastes of clipboard content the service has found
sensitive. **This is best-effort enforcement, not comprehensive data-loss
prevention**: it covers specific paths on a cooperating desktop and has
known gaps (see "Limitations" below). Nothing runs unless a policy turns it
on.

### Policies

| Type | What it does |
|---|---|
| `monitor_clipboard` | Scans text copied to the clipboard and reports findings (`copy` events). Never blocks anything. |
| `block_sensitive_clipboard` | Everything `monitor_clipboard` does (it turns monitoring on by itself), **plus** blocks keyboard pastes of content found sensitive (`paste_blocked` events). |
| `detect_screen_text` | **Not implemented yet** -- there is no screen capture or OCR in this build. The type exists in the database and API for the later OCR phase, but the console doesn't offer it (an existing one can only be kept disabled), and an agent that receives it only reports that screen capture is unavailable. |

None of these carry configuration. Clipboard monitoring **doesn't decide by
itself what is sensitive** -- it reuses the existing detectors and their
policies:

- **PII** is found only if an enabled `pii_discovery` policy applies to the
  endpoint, using exactly its built-in detectors and custom regex/keyword
  rules (its location scoping is about files and is ignored for the
  clipboard). Without one, no PII is ever detected on the clipboard, so
  nothing is ever blocked either.
- **Suspicious URLs** are checked only while `detect_phishing_url` is on,
  with the same live blocklist (URLhaus, refreshed by the browser detector
  -- there is no second refresh loop) and typosquat heuristic as section
  13. Only the host is kept. URL findings are reported but never block a
  paste.

### How it works: a helper in each user session

The agent service runs as LocalSystem in **Session 0**, which has no access
to a user's clipboard or keyboard. So while one of the policies above needs
it, the service launches a **session helper** into each active interactive
session: the same executable, started as that session's user, at
below-normal priority. One helper per session; none at all when no policy
needs one (sessions aren't even enumerated then).

- **Restricted pipe.** The service and helper talk over a named pipe with a
  random per-launch name, a single instance, and an ACL that admits only
  SYSTEM and that session's user (network access denied). The service
  accepts only the process it launched, in the expected session; the helper
  accepts only a Session 0 server. Messages are a small versioned,
  length-prefixed JSON protocol with a fixed set of message types and
  bounded fields; anything malformed, oversized or unexpected ends the
  connection. Rate-limited.
- **The service stays authoritative.** The helper only reads the clipboard
  and forwards text over the pipe; the **service** runs the detectors,
  decides whether content is sensitive, and sends the helper a verdict for
  that exact clipboard sequence number (sensitive yes/no -- no finding
  details). The helper only enforces verdicts.
- **Lifecycle.** Logon -> a helper starts (within a few seconds); logoff,
  disconnect or fast user switch -> it is stopped; all clipboard policies
  off or service stop -> every helper is stopped. A crashed helper is
  restarted with backoff. At logoff the helper reports that its session is
  ending so it isn't relaunched; Windows' own logoff notification is a
  later backstop.
- **Browser sensing uses it too.** The address bar (`detect_phishing_url`)
  and browser file dialogs (`monitor_browser_uploads`) are part of the
  user's desktop, so the helper reads them as well
  (`BrowserHelperSensors.cs`) and either policy starts a helper. It sends
  the foreground browser's address when it changes, and the files named in a
  file dialog plus the page's host; the service checks that the browser
  belongs to that session, applies the policy's scope and does all the
  analysis. An agent started by hand with `dotnet run` senses in-process.
- **What's read.** Plain text only, and only changes made after the helper
  started (content already on the clipboard is never read). Content that
  the source application marks for clipboard monitors to skip -- what
  password managers do -- is never read. Copied files and images are not
  scanned. Rapid changes are coalesced; each change is scanned once.

### What's stored (migration `0031_clipboard_and_screen_text_events.sql`)

Migration `0031` adds the three policy types, the `screen_text` incident
source, and two event tables: `clipboard_events` (`copy`, `paste`,
`paste_blocked`) and `screen_text_events` (no producer yet). Apply it like
every other migration, **in order** -- it comes after
`0023`-`0030` (file event user/old path, hashing, copy/move and type
detection, PII content source); if your database skipped any of those,
apply them first.

Each row is **one finding**: for PII, the detector's masked value,
detection type, rule name, confidence, risk score and checksum flags; for a
URL, the host and which check matched. Plus provenance: Windows session id,
user, the policy that applied, and for pastes the destination executable
name (never a window title) plus, for a few well-known apps, a readable
label derived from that executable name alone (e.g. `slack.exe` -> "Slack",
`chrome.exe` -> "Browser (chrome)"; unknown apps get none), which the
incident summary uses. **No clipboard text, full URL or screenshot is
stored anywhere** -- there is no column that could hold one -- and the
agent never logs clipboard content. Findings are queued locally in a
DPAPI-encrypted queue (`clipboard-events-queue.jsonl`) until uploaded.
Every row becomes an incident and alert (`source = clipboard`;
`action_taken = blocked` for `paste_blocked`, otherwise `logged`). Both
tables follow the same RLS pattern as the other event tables (authenticated
read with role check, no client writes, anon/public grants revoked).

### Paste blocking (`block_sensitive_clipboard`)

While blocking is on, the helper installs a low-level keyboard hook on its
own thread and blocks:

- **Ctrl+V**
- **Ctrl+Shift+V**
- **Shift+Insert**

-- only when the clipboard's **current** sequence number has a
**sensitive** verdict from the service. No verdict, a pending verdict, a
non-sensitive verdict, or a verdict for older content -> the paste goes
through. Copying anything new immediately invalidates the old verdict. The
hook is removed as soon as blocking is turned off (and with the helper
process if it exits or crashes). Monitoring alone never installs it. The
service records a `paste_blocked` event only for a report that matches its
own record of what it found sensitive, in that session, since blocking was
last switched on. Blocking is silent (no user notification yet).

### Limitations

Blocking is **best effort**. These are not blocked (verified on an
installed agent where noted):

- **Applications running as administrator** (verified): Windows doesn't
  deliver keystrokes for elevated windows to the helper's hook.
- **Context-menu, Edit-menu and toolbar paste** (verified) -- no keystroke
  for the hook to see. Intercepting these would need code injected into
  every application, which this product deliberately doesn't do.
- **Drag-and-drop** -- doesn't use the clipboard at all.
- **Remote desktop, VM and Citrix sessions** -- the remote side handles the
  keys and clipboard.
- **Win+V clipboard history -- partial.** Picking an item puts new content
  on the clipboard and pastes it before the service has judged it.
- **The pending-verdict window**: a paste within roughly 0.2-0.3 s of the
  copy, before the service's verdict arrives, is not blocked.
- **Content that predates a helper restart** (helper crash, service
  restart, logon, blocking switched on): it isn't read, so it isn't
  blocked until something is copied again.
- Windows silently removes a low-level hook that keeps responding too
  slowly; there is no notification if that happens. The hook does almost
  nothing per keystroke to make this unlikely.
- On logoff, if the helper is ended before it can report the session
  ending, the service may relaunch it once into the closing session for a
  few seconds (harmless: that desktop gets no more input).
- Monitoring has the same "what's read" limits as above (plain text only,
  skipped/excluded content, rapid changes coalesced).

URL findings inherit the browser detector's blocklist behavior: URLhaus
lists URLs, reduced to their host, so shared hosts (e.g. `github.com`,
`drive.google.com`) can be flagged.

### Verifying it's working

`agent/tools/Verify-SessionHelper.ps1` checks the installed service and its
helper from an elevated prompt in the user's session: service identity and
session, helper session/user/parent, pipe naming and single-instance,
restart after a kill, logoff/logon, and teardown when the policies are
off. It changes nothing except killing the helper in `-Step Restart`; see
the script's header for the steps. The agent log (`[HELPER]`,
`[CLIPBOARD]` lines) shows helper status -- including whether the paste
hook is installed -- and counts of findings, never content.

Upgrading an installed agent in place: `install.ps1` copies the new files
before stopping the old service, which fails while it runs. Stop it first
(with the service's restart-on-stop recovery suspended), then run
`install.ps1`, which re-applies the recovery settings.


## 15. UEBA-Lite foundation (Round 1 -- data only)

The first of several UEBA rounds. **Round 1 builds the data foundation and
nothing else**: a consistent, indexed, privacy-minimal stream of per-user
activity for later behavioural baselines. There are **no** baselines,
z-scores, anomaly detection, risk scores, behavioural alerts or escalation
yet -- those are Rounds 2 and 3.

Full reference: `docs/ueba-foundation.md`. Test and verification record:
`VERIFICATION-ueba-round1.md`.

### How it works

Existing Aegis events live in seven differently-shaped tables
(`file_events`, `clipboard_events`, `screen_text_events`, `print_events`,
`browser_upload_events`, `pii_scan_events`, `phishing_url_events`). A
background sync in the manager (`manager/server/src/lib/ueba/sync.js`) reads
new rows in bounded keyset batches, normalizes each in Node
(`normalize.js` -- pure and deterministic, reusable by baseline code), and
stores a compact copy in one table, `ueba_events` (migration
`0044_ueba_foundation.sql`). The agent and the agent ingest routes are
untouched, so no per-event work is added to the endpoint.

- **User identity** is the event's own Windows account, lower-cased
  (`domain\user`). Sources with no user (`browser_upload_events`,
  `pii_scan_events`, `phishing_url_events`) are stored as `unresolved` and
  excluded from per-user queries. `endpoints.logged_in_user` is never used to
  fill gaps -- it is who is logged in *now*, not who did something earlier.
- **Privacy**: file paths and names, document names, masked values, URLs and
  clipboard/OCR text are never copied. Only coarse categories are kept; the
  source row (`source` + `source_event_id`) remains the system of record.
- **Data quality**: duplicates are impossible (unique on source + source
  id); malformed rows are counted and logged, never silently dropped;
  anything unusual the normalizer decides is recorded in `quality_flags`
  (`user_unresolved`, `timestamp_missing`, `unknown_event_type`,
  `pre_ueba`, ...).

### Turning it on

1. Apply `0044_ueba_foundation.sql`.
2. Set `UEBA_SYNC_ENABLED=true` in `manager/server/.env` (off by default so a
   deployment without the migration is unaffected) and restart the manager.
3. Check it: `select source, rows_synced, rows_rejected, last_error from
   ueba_sync_state;`

Per run, per source, the sync reads at most 20 batches of 500 rows.

### API (read-only)

`GET /api/ueba/events`, `/events/:userId` and `/activity/:userId`.
`admin`, `auditor` or `super_admin` only (admin roles also need MFA) --
stricter than the detection-log pages because these rows describe named
people. Time windows are capped at 90 days, pages at 500 rows, and
pagination is keyset (`limit` + `next_cursor`). Parameters and response shapes
are in `docs/ueba-foundation.md`.

### Limitations that matter for Round 2

- Three sources carry no user, so their rows cannot feed per-user baselines
  until `user_name` is added to those tables and the agent payloads.
- Clipboard and screen-text rows exist only for sensitive findings, and only
  while the matching policy (`monitor_clipboard`, `detect_screen_text`) is
  enabled -- not general clipboard or application usage.
- No Aegis source records customer/profile access, general application usage
  or endpoint authentication yet. The schema accepts those categories; nothing
  fills them.
- File events recorded by an agent older than migration `0023` have no user,
  permanently.
- No retention/pruning of `ueba_events` (same open follow-up as the other
  event tables).

## 16. UEBA-Lite baselines (Round 2 -- normal behaviour only)

Round 2 builds, per user, a statistical description of **normal** behaviour
from the Round 1 event stream: overall activity, application usage and file
access. It does **not** score, flag or alert on anything -- there is no z-score,
anomaly detection, risk score or escalation yet. (The clipboard-frequency,
customer-profile, after-hours and daily-activity baselines arrived in Round 3 --
see section 17.)

Full reference (rules, schema, API, the contract for the anomaly engine, known
limitations): `docs/ueba-baselines.md`. Test and verification record:
`VERIFICATION-ueba-round2.md`.

### How it works

`ueba_baseline_aggregate` (migration `0045_ueba_baselines.sql`) reads one
user's events for a window of whole local days in a single SQL pass and
returns, for each measured behaviour, the mean and sample standard deviation of
its **daily count** (missing days count as 0). `service.js` applies the
sufficiency rules and `ueba_baseline_store` saves the result atomically into
`ueba_user_baselines` (one row per user) and `ueba_baseline_stats` (one row per
behaviour -- the table the anomaly engine reads). A baseline with too little
data is stored as `insufficient_data` or `inactive` with **no statistics**.

### Turning it on

1. Apply `0045_ueba_baselines.sql` (after `0044`) and keep `UEBA_SYNC_ENABLED=true`.
2. Build one on demand: `POST /api/ueba/baselines/<url-encoded DOMAIN\user>`
   as an admin (with MFA). Or set `UEBA_BASELINE_REFRESH_ENABLED=true` to let
   the manager build and refresh baselines in the background.
3. Check it: `select user_id, status, status_reason, sample_count from
   ueba_user_baselines;`

Defaults are deliberately conservative: a baseline is `ready` only with at
least 50 events, 10 observed days (7 before Round 3; now matches the
statistical engine's minimum sample count) and 5 active days in the window
(30 days).
All of this is configurable (`UEBA_BASELINE_*` in `.env.example`); the
thresholds in force are stored on each baseline (`thresholds`). Environment
changes need a manager restart.

### OPEN DECISION (team): filter file-system noise out of the file-access baseline?

**Status: not decided, not implemented.** Today the file-access baseline keeps
**every** file event, on purpose ("outliers are history"). A real run on a
developer machine showed what that costs:

- About 40% of one user's 12,582 events had no extension, and most of the rest
  were tool/build churn -- `.lck`, `.lock`, `.tmp`, `.pyc`, `.pdb`, `.cache`,
  `.crdownload`, VM files (`.vmem`, `.nvram`) -- not something the person did.
- That inflates the means and standard deviations (daily total mean 1,797,
  standard deviation 1,379), so the numbers describe the tools, not the user.
- 99.9% of events were in one location (`downloads`), so the location
  breakdown carried almost no information for that user.

Options for the team:

| | Option | Trade-off |
|---|---|---|
| A | **Keep as is** (current) | Nothing hidden; statistics are noisy on developer/VM machines and a later z-score engine will see wide deviations. |
| B | **Configurable extension ignore-list in the baseline aggregation** (suggested starting point), e.g. `UEBA_BASELINE_IGNORE_EXTENSIONS=tmp,lock,lck,pyc,pdb,cache,crdownload`. Ignored events are left out of the per-behaviour statistics but **counted** in the baseline (like `excluded_event_count` for bad timestamps), so nothing disappears silently. | Cleaner statistics. Risk: an attacker can hide behind an ignored extension -- mitigated by keeping a separate `file_access / noise:total` statistic so a surge in ignored files is still measurable. |
| C | Filter in the Round 1 normalizer / `ueba_events` | **Not recommended**: it discards data for every later consumer and cannot be undone. |
| D | Per-process filtering (ignore files written by build tools/IDEs) | Most accurate, but needs the agent to report the writing process, which no Aegis file event carries today. |

Open questions to settle first: which extensions belong on the list and who
owns it; whether files with no extension should be ignored or stay as
`type:__unknown__`; whether the ignore-list applies to the activity baseline
(`overall_activity`) as well as `file_access`; whether Teammate 2's statistical
engine should receive the noise statistic.

Where it would change: the `ev` CTE of `ueba_baseline_aggregate` in a new
migration (do not edit `0045` after it has been applied), `config.js`
(parse/validate the list), the `thresholds` snapshot stored on each baseline
(so a baseline records which list it used), and `uebaBaselineDb.test.js`.
Existing baselines would need a recalculation to pick the change up.

### Other known limitations

- Application usage only reflects screen-text and clipboard findings, not full
  application use; distinct files cannot be counted (no path or hash stored).
- No baseline history -- a recalculation overwrites the previous numbers.
- Creating or recalculating a baseline is not written to `audit_logs`.

The complete list is in `docs/ueba-baselines.md`.

## Repo layout

```
manager/
  supabase/   SQL migrations (endpoints, groups, enrollment codes, auth/roles, policies, file activity, file-copy policy, browser upload detection, printing policy/events, incidents/alerts, audit logs, realtime, agent health + remote commands, agent updates, notification channels, URL phishing detection, clipboard/screen-text events, print/USB/Bluetooth/browser-upload/network security, UEBA event foundation, UEBA baselines, UEBA anomaly results and persistent anomalies)
  server/     Express API layer, holds the Supabase service role key
  frontend/   React + Vite admin console, holds the Supabase anon key
agent/        .NET 8 Worker Service, talks only to the Express API
```


## Out of scope for this milestone

Enforcement for any channel other than USB mass storage, USB devices (see
"USB device security"), USB file-copy by extension, printing, Bluetooth
post-pairing remediation (see "Bluetooth device security"; Bluetooth
pairing-request interception and per-profile blocking remain out of scope),
and best-effort keyboard paste blocking (section 14)
(other clipboard paths, screenshot, email, browser
upload blocking, cloud storage, FTP, network-share blocking -- each is a
separate future milestone, adding its own policy `type` and its own
enforcer implementation; browser upload *detection*, as opposed to
blocking, is covered by the milestone below), device allowlisting by
vendor/device ID, incident records for USB/file-copy block events
(those channels don't report violation events to the manager yet -- see
section 9; print and browser-upload incidents exist as of that milestone),
sensitive data discovery and reports. Self-protection/tamper resistance is
implemented as of section 11; agent auto-update and the notification-
delivery pipeline are implemented as of section 12, with the real binary-
swap mechanics and SMS delivery explicitly deferred -- see section 12's
"Known limitations." A reliable restart_agent implementation (see "Known
limitation" in section 10) is also a follow-up, not complete in this
version. Also explicitly out
of scope for the user-management milestone specifically: user
deletion/deactivation (Supabase Auth user deletion has more edge cases --
follow-up), SSO/OAuth providers, session timeout policies, and audit
logging beyond login history. Also explicitly out of scope for the file
activity monitoring milestone specifically: reading/scanning file
*contents*, sensitive-data pattern matching, file classification/labeling,
blocking any file operation, screenshots/evidence capture, creating
incident records from file activity (this data is what will feed Incident
Management later, but no incident logic exists yet), and automated
retention/pruning of `file_events` (see "Retention" above). Also
explicitly out of scope for the file-copy-blocking milestone specifically:
kernel-mode filesystem filtering / true prevention (see "block_file_copy"
above for why), network share monitoring, cloud upload/browser upload
blocking, email attachment blocking, clipboard monitoring, printing
control, screenshot blocking, and per-user (as opposed to per-group)
exceptions. Also explicitly out of scope for the browser upload detection
milestone specifically: actually blocking uploads (see "Why this exists,
and why it doesn't block" above), browser extension development, deep
packet inspection, any cloud-storage-provider API integration, and email
attachment scanning (a separate future milestone).Also explicitly out of scope for the printing-control milestone specifically: watermarking
printed documents, capturing the actual document content, printer
allowlisting by name/vendor ID, network printer discovery beyond what's
needed to log which printer was used, and a port-monitor/print-processor
filter driver for true pre-spool prevention (see "Print security" above
for why). Also explicitly out of scope for the audit-logs milestone
specifically: agent-side actions (policy application, enforcement events
-- already covered by the incident/event system, see section 9),
read/access logging (only writes are recorded), and automated
retention/pruning of `audit_logs` (see "Audit logs" above). Also
explicitly out of scope for the phishing-detection milestone
specifically (see section 13): **email phishing detection entirely**
(no real mail-client integration exists on this agent yet -- deferred,
not simulated with an interim OCR-based extractor), "mismatched
display-text vs actual link" detection (no page-DOM visibility exists to
support it), blocking/quarantining a flagged navigation (detection/
logging only, same as browser upload detection), and the ML-classifier
approach an earlier unmerged branch explored (see section 13's "What was
investigated but not reused" -- a deliberate scope decision, not a gap).
All come later.

Also explicitly out of scope for UEBA-Lite Round 1: user baselines (activity,
application, file, clipboard, customer-profile, after-hours, daily),
statistical deviation and z-scores, anomaly and persistent-anomaly detection,
user risk scores, behavioural alerts and risk escalation -- all later rounds.

## 17. UEBA specialized baselines (Round 3)

Round 3 extends the Round 2 engine (no parallel engine, same scheduler, same
`ueba_baseline_stats` table and statistics contract) with four specialized
baselines per user: **clipboard frequency, customer-profile access, after-hours
and daily activity**. Like Round 2 it only *describes* historical behaviour --
no z-scores, anomaly detection, risk scores or alerts.

Full reference (rules, schema, API, contract, limits):
`docs/ueba-specialized-baselines.md`.

### The one rule to remember

**A missing day is not a zero day.** A day counts toward a specialized baseline
only if it was *observed*: the user had a relevant event, or there is evidence
monitoring was running (agent heartbeats; for clipboard also an effective
clipboard policy; for profile access a live upstream feed). Other days are
**gaps**: left out of the mean and standard deviation and reported
(`gap_days`, `telemetry_status`). "Telemetry unavailable" and "verified zero
activity" are different states.

### What each module needs

| Module | `activity_type` | Ready when | Honest limits |
|---|---|---|---|
| clipboard_frequency | `clipboard_activity` | >= 10 observed days | Aegis records only *sensitive* clipboard findings while the clipboard policy is on, so this is sensitive-clipboard frequency. Counts only, never content. |
| customer_profile_access | `customer_profile_access` | upstream feed present and >= 10 observed days | **Aegis has no profile-access telemetry.** Reports `unavailable` / `no_source` until an upstream module calls `ingestCustomerProfileAccess` (contract in the docs). Identifiers are stored only as keyed hashes. |
| after_hours | `after_hours_activity` | working hours configured, >= 50 scheduled events, >= 10 observed days | **No default schedule**: `unconfigured` until set. Describes `established_pattern` (>= 5 days and >= 30% of days), never anomalies. |
| daily_activity | `daily_activity` | 50 events, 10 observed days, 5 active days | Quiet days are verified zeros only with heartbeat evidence; otherwise gaps (`data_quality: active_days_only`). |

### Turning it on

1. Apply `0046_ueba_specialized_baselines.sql` (after `0045`). It adds the
   heartbeat liveness ledger, working-hours table and module status table.
2. Rebuild baselines: `POST /api/ueba/baselines/<user>/recalculate`, or enable
   the background refresh (rules version 2 makes existing baselines due
   immediately). Each baseline response now lists its `modules`.
3. **Configure working hours** (admin, MFA) or after-hours stays `unconfigured`:
   `PUT /api/ueba/working-hours/org` with
   `{"tz":"Asia/Karachi","workdays":[1,2,3,4,5],"start":"09:00","end":"18:00"}`.
   Per-user and per-endpoint schedules override it
   (`/api/ueba/working-hours/users/<user>`, `.../endpoints/<id>`). Changes are
   audit-logged and apply at the next recalculation.
4. Let agents run. Heartbeats now write one row per endpoint per hour to
   `ueba_endpoint_liveness`; quiet days only become verified zeros from that
   point on (nothing is back-filled).

### Configuration added

`UEBA_BASELINE_MIN_LIVE_HOURS` (4), `UEBA_BASELINE_AFTER_HOURS_PATTERN_SHARE`
(0.3), `UEBA_BASELINE_AFTER_HOURS_PATTERN_MIN_DAYS` (5),
`UEBA_LIVENESS_RETENTION_DAYS` (100), and `UEBA_PROFILE_HASH_KEY` (required,
>= 16 characters, only if a profile-access feed is ever wired in).
`UEBA_BASELINE_MIN_OBSERVED_DAYS` now defaults to 10.

### Contract for the statistical / anomaly engine

`GET /api/ueba/baselines/<user>/statistics` returns the Round 2 rows plus a
`data_quality { module, module_status, telemetry_status, observed_days,
gap_days }` block on specialized rows. For those rows `sample_count` is the
number of *observed* days. Only score a metric whose module is `ready`; treat
`partial` telemetry as lower confidence.

### Verification record

571/571 tests pass (488 from Rounds 1-2 plus 83 new: DST, boundary times,
time zones, overnight shifts, gap-vs-zero rules, atomic rollback, idempotency,
privacy, API authorization). Verified live on a real Supabase: modules appear on
recalculate, profile access reports `no_source`, after-hours is `unconfigured`
until working hours are set and `ready` afterwards, and the working-hours change
is recorded in `audit_logs`.

## 18. UEBA-Lite anomaly detection and persistence (integrated)

The detection half (statistical engine, NORMAL / SUSPICIOUS / ANOMALOUS
classification, persistent anomaly episodes) now runs on the baselines of
sections 15-17. Full reference, including the field-by-field contract and the
hosted deployment plan: `docs/ueba-integration.md`. Layer contracts:
`docs/ueba-statistical-contract.md`, `docs/ueba-anomaly-contract.md`,
`docs/ueba-persistence-contract.md`.

- **Link:** `lib/ueba/detectionAdapter.js` -- `scoreBaselineObservation(client,
  { userId, activityType, metricKey, observedValue, window })` scores one
  completed local day of one baseline metric against the stored baseline and
  records the result (`ueba_anomaly_results`, migration `0047`) and its
  persistence episode (`ueba_persistent_anomalies`, `0048`). Only `ready`
  baselines/modules are scored; a day inside the baseline window is refused;
  re-scoring a day is idempotent.
- **Turning it on:** apply `0047` and `0048`; set
  `UEBA_PERSISTENCE_SWEEPER_ENABLED=true` so open episodes expire/recover on time.
  Baselines are daily, so set `UEBA_PERSISTENCE_WINDOW_SECONDS` to at least
  `(UEBA_PERSISTENCE_MIN_ANOMALIES - 1)` days plus one second (e.g. `604800`):
  the 24-hour default can never be met by one observation per day.
- **Not there yet:** nothing produces the daily observed values or calls the
  adapter on a schedule; no customer-profile or authentication telemetry exists;
  no anomaly API routes, risk score, behavioural alerts or escalation.

## 19. UEBA daily pipeline -- Round 1: daily observation aggregation

`lib/ueba/observation/` turns `ueba_events` into the observed value of one completed local day for every
metric of a ready baseline, counted exactly as the baseline engine counts (migration `0049`), with explicit
handling of zero-versus-missing telemetry, DST days, late events and event-stream lag. It starts no job and
scores nothing by itself. Migration `0050` (and matching edits to `0047`/`0048`) restricts the anomaly and
persistent-anomaly tables to admin / auditor / super_admin. Full reference, findings and commands:
`docs/ueba-daily-observation.md`.
