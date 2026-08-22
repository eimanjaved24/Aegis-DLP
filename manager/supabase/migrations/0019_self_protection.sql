-- Endpoint DLP - Self-Protection / Tamper Resistance (spec sections M & P).
--
-- Design notes:
--   * uninstall_tokens mirrors enrollment_codes almost exactly (migration
--     0003/0004) -- single-use, time-limited, admin-generated, scoped to
--     one endpoint. Modeled on the same mechanism CrowdStrike Falcon's
--     "maintenance token" uses for uninstall/tamper protection: a
--     cloud-verified, single-use, per-host token generated on demand from
--     the admin console, not a static shared password. See this
--     migration's companion README section for the citation.
--   * Scoped to a single endpoint_id (not global) -- same "no bulk actions
--     in v1" reasoning as remote_commands (migration 0015): a token
--     issued for one machine should not be usable to uninstall a
--     different one.
--   * expires_at defaults to a short window (1 hour, not enrollment
--     codes' 24h) -- an uninstall token is meant to be requested and used
--     immediately by someone standing at the console/machine right then,
--     not held in reserve. A short window limits the damage if a token
--     leaks (chat, screenshot, etc.) before it's used.
--   * used_at (nullable) marks single-use, same pattern as
--     enrollment_codes.used_at.
--   * requested_by references profiles, same attribution pattern as
--     remote_commands.requested_by -- on delete set null, not cascade,
--     so the audit trail survives an admin account being removed later.
--   * RLS: read access follows the same authenticated + role/MFA-aware
--     pattern as everywhere else in this schema. Only admin/super_admin
--     can generate one via Express (service role write); verification
--     (marking used_at) only ever comes from the agent's own
--     token-authenticated call, same access model as policy_acknowledgments.
--   * No realtime needed here (unlike remote_commands/endpoint_health) --
--     token generation/use isn't something the console needs to watch
--     live; the ALERT written alongside generation (see below) is what
--     surfaces this to admins in real time instead.

create table if not exists public.uninstall_tokens (
  id             uuid primary key default gen_random_uuid(),
  endpoint_id    uuid not null references public.endpoints (id) on delete cascade,
  token_hash     text not null,
  requested_by   uuid references public.profiles (id) on delete set null,
  requested_at   timestamptz not null default now(),
  expires_at     timestamptz not null default (now() + interval '1 hour'),
  used_at        timestamptz
);

create index if not exists uninstall_tokens_endpoint_id_idx on public.uninstall_tokens (endpoint_id);
create unique index if not exists uninstall_tokens_token_hash_idx on public.uninstall_tokens (token_hash);

alter table public.uninstall_tokens enable row level security;

drop policy if exists "authenticated users can read uninstall_tokens" on public.uninstall_tokens;

create policy "authenticated users can read uninstall_tokens"
  on public.uninstall_tokens
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: generation
-- goes through POST /api/endpoints/:id/uninstall-token (service role,
-- admin/super_admin only), verification through POST
-- /api/agents/uninstall-token/verify (service role, endpoint-token-
-- authenticated), same access model as enrollment_codes/remote_commands.

-- ---------------------------------------------------------------------
-- Widen alerts.type (migration 0013) to accept the two new alert types
-- this migration introduces:
--   * uninstall_token_generated -- written the moment an admin generates
--     a token (see POST /api/endpoints/:id/uninstall-token), before the
--     token is ever used. Deliberately stronger than the reference
--     implementation this whole mechanism is modeled on: CrowdStrike's
--     maintenance token flow is silent until someone checks the console,
--     so a single compromised or careless admin account could quietly
--     generate and use a token unnoticed. Surfacing generation itself,
--     not just usage, closes that gap -- every other admin sees it in
--     their Alert Center in near real time.
--   * tamper_attempt -- written by the agent itself (POST
--     /api/agents/tamper-alert) when it detects it was restarted without
--     an expected-restart marker -- i.e. something stopped the service
--     outside of a legitimate remote restart_agent command or an
--     authorized (token-verified) uninstall.
-- Postgres auto-names an unnamed inline check constraint
-- <table>_<column>_check, matching migration 0013's alerts.type
-- constraint exactly -- drop and re-add with the expanded list rather
-- than adding a second constraint, so there's still exactly one check on
-- this column.
-- ---------------------------------------------------------------------
alter table public.alerts drop constraint if exists alerts_type_check;
alter table public.alerts add constraint alerts_type_check
  check (type in ('incident_created', 'agent_offline', 'policy_changed', 'uninstall_token_generated', 'tamper_attempt'));