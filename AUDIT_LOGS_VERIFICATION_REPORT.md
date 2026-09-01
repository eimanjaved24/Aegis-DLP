# Verification Report — Audit Logs (Spec Section N)

Scope: `feature/audit-logs` branch. Covers the `audit_logs` migration, the
audit-logging helper, wiring into every admin-facing write route, the
`GET /api/audit-logs` route, the console Audit Log page, and the README
section.

## Summary

| Deliverable | Status |
|---|---|
| Migration (`0015_audit_logs.sql`) | ✅ Written (table, indexes, RLS read policy, no anon/authenticated writes). Not yet applied to a live project — see "Not verified" below. |
| Audit-logging helper (`manager/server/src/lib/auditLog.js`) | ✅ Written; never throws (mirrors `lib/alerts.js`); syntax-checked |
| Wiring into every existing admin-facing write route | ✅ 11 write handlers across 7 route files — full list below |
| `GET /api/audit-logs` route (`routes/auditLogs.js`) | ✅ Written + registered in `src/index.js`; pagination + actor/action/date filters |
| Console Audit Log page (`AuditLogsPage.jsx`) | ✅ Written; expandable old/new diff; tab gated admin/auditor/super_admin in `App.jsx` |
| README section 10 ("Audit logs") + roles table + API list + key-tables mention | ✅ Updated |
| Server tests (`npm test`) | ✅ 17/17 pass (policyResolver suite unaffected) |
| Server syntax (`node --check` on all touched files) | ✅ All pass |
| Frontend lint (`npm run lint`) | ✅ 0 errors (1 pre-existing warning in `useAuth.jsx`, untouched) |
| Frontend build (`npm run build`) | ✅ Success (89 modules, no errors) |

## Instrumented routes (the explicit list)

Every existing admin-facing write route from prior milestones now records
its action via `logAuditAction(req, ...)` on success, with before/after
snapshots where applicable. Nothing was missed: the read-only routes
(`GET` endpoints/groups/policies, sync-status views, file-events,
browser-upload-events, incidents, alerts, login history, users) are
deliberately not logged — this is a *write* audit trail.

| Route (file) | Action logged | old_value | new_value |
|---|---|---|---|
| `PATCH /api/endpoints/:id` (`routes/endpoints.js`) | `endpoint.rename` | endpoint row before (audit select list) | endpoint row after |
| `DELETE /api/endpoints/:id` (`routes/endpoints.js`) | `endpoint.remove` | endpoint row | null |
| `POST /api/groups` (`routes/groups.js`) | `group.create` | null | created group row |
| `PATCH /api/groups/:id` (`routes/groups.js`) | `group.rename` | group row before | group row after |
| `DELETE /api/groups/:id` (`routes/groups.js`) | `group.remove` | group row | null |
| `POST /api/policies` (`routes/policies.js`) | `policy.create` | null | created policy row (full object) |
| `PATCH /api/policies/:id` (`routes/policies.js`) | `policy.update` | full policy row before | full policy row after |
| `DELETE /api/policies/:id` (`routes/policies.js`) | `policy.delete` | full policy row | null |
| `POST /api/enrollment-codes` (`routes/enrollmentCodes.js`) | `enrollment_code.generate` | null | `{ code, expires_at }` (code also in `target_id`) |
| `PATCH /api/users/:id/role` (`routes/users.js`) | `user.role_change` | profile row before (old role) | profile row after (new role) |
| `PATCH /api/incidents/:id` (`routes/incidents.js`) | `incident.update` | incident row before | incident row after (status/note/resolved_by) |
| `POST /api/alerts/:id/ack` (`routes/alerts.js`) | `alert.acknowledge` | alert row before | alert row after |

### Scope decisions worth confirming

1. **Incidents and alerts included.** The spec's parenthetical listed
   "(endpoints, groups, policies, enrollment codes, user role changes)",
   but the top-level goal is "every meaningful admin action" — so the two
   remaining admin-facing write routes from Round 2 (`PATCH
   /api/incidents/:id` and `POST /api/alerts/:id/ack`) are instrumented
   too. Easy to drop if out of scope; flagging per the brief's "list them
   explicitly so we can confirm nothing was missed".
2. **Granularity for complex objects (policies).** Full-row jsonb
   snapshots before/after, not per-field deltas. `old_value`/`new_value`
   hold the entire stored row (extensions array included); the frontend
   diff view computes the changed fields client-side. This keeps call
   sites trivial and makes the trail self-contained.
3. **Enrollment codes.** The generated code itself is stored in
   `target_id` and `new_value`. It's single-use, 24h-expiry, and only
   visible to admin/auditor/super_admin — flagged in the README's
   limitations.
4. **Reads are not logged** — only writes, per the spec ("track every
   meaningful admin action").

## What was verified (static)

- All touched server files pass `node --check` (syntax).
- `npm test` (server) passes: 17/17, including the untouched
  `policyResolver` suite.
- `npm run lint` (frontend): 0 errors; the single warning is pre-existing
  in `hooks/useAuth.jsx` (fast-refresh only-export-components), not from
  this milestone.
- `npm run build` (frontend): production build succeeds.
- Grep-verified: every write handler above contains exactly one
  `logAuditAction` call (21 total matches across the codebase, 11 of them
  in route handlers + 1 in the helper itself + imports).
- Migration reviewed against the repo's established conventions
  (migrations 0005/0013): RLS read policy uses
  `current_user_role() in ('admin','auditor','super_admin')` +
  `session_meets_role_requirements()`, identical to `login_history`;
  action values use a text check constraint like every other enumerated
  column; indexes mirror the incidents set; no anon/authenticated write
  policies.

## Not verified (needs a live environment)

- The migration has **not been applied to a live Supabase project** (no
  live project/credentials in this repo). Apply `0015_audit_logs.sql`
  via the Supabase SQL Editor and confirm with:
  `select column_name from information_schema.columns where table_name =
  'audit_logs';` and `select * from pg_policies where tablename =
  'audit_logs';`.
- End-to-end behavior (performing an admin write and confirming the row
  lands in `audit_logs`, plus the page's diff view) needs a running
  manager + console + signed-in admin/auditor session.
- RLS read access for each of admin/auditor/super_admin (and denial for
  read_only) has not been exercised against a live project.
