-- Endpoint DLP - Remote Administration Actions + Agent Health Monitoring
-- (spec sections L & M).
--
-- NOTE ON NUMBERING: this branch's main did not yet include
-- feature/printing-control at the time of writing, which separately
-- claims 0012_print_events.sql on its own branch. Whichever of these two
-- merges second will need renumbering -- confirm with the team before
-- merging either.
--
-- Design notes:
--   * endpoint_health is a SEPARATE table from endpoints, upserted on
--     every heartbeat (one row per endpoint, latest snapshot only -- not
--     a history table for v1) rather than new columns on endpoints
--     itself. Rationale: keeps the frequently-read endpoints table lean
--     (health data changes every 30s per endpoint on a live fleet, unlike
--     the comparatively stable columns already on endpoints), and mirrors
--     the existing split-by-concern pattern in this schema (endpoints /
--     endpoint_secrets, policies / policy_acknowledgments) rather than
--     accumulating unrelated concerns onto one row. Also means adding
--     health history/trending later is a new table, not an endpoints
--     migration.
--   * cpu_usage_percent / ram_usage_percent / disk_usage_percent are all
--     nullable: the agent's WMI-based collector (AgentHealthCollector.cs)
--     is deliberately best-effort per metric -- a single WMI query
--     failing on a given machine returns null for just that metric rather
--     than failing the whole heartbeat, so this table has to accept
--     partial data rather than requiring all three.
--   * uptime_seconds is agent process uptime (since the Worker Service
--     last started), not OS/machine uptime -- meaningfully different
--     (agent restart via the remote_commands restart_agent action, or a
--     crash/manual restart, resets this even if the machine itself has
--     been up for weeks). Not nullable: this one is always computable
--     from the agent's own in-memory start time, no external
--     dependency/failure mode the way the WMI-based metrics have.
--   * updated_at reflects when Express last wrote this row (i.e. last
--     successful heartbeat with health data), same "server receipt time"
--     convention as file_events.synced_at / print_events.synced_at.
--   * RLS: same authenticated + role/MFA-aware read pattern as every
--     other table in this schema (session_meets_role_requirements()).
--     Writes only ever come from the agent's own token-authenticated
--     heartbeat call (service role, via Express), same as endpoints
--     itself.
--   * Realtime is enabled here (unlike file_events/print_events) because
--     the Endpoints page's per-row health indicator (spec: "small health
--     indicator per row... tooltip or expandable detail") is expected to
--     update live as heartbeats arrive, the same UX the endpoints/
--     policies tables already give via realtime -- a paginated/manually-
--     refreshed table would feel wrong for something that changes this
--     frequently and is shown inline on a page that's already live.

create table if not exists public.endpoint_health (
  endpoint_id         uuid primary key references public.endpoints (id) on delete cascade,
  cpu_usage_percent   numeric(5, 1),
  ram_usage_percent   numeric(5, 1),
  disk_usage_percent  numeric(5, 1),
  uptime_seconds      bigint not null default 0,
  updated_at          timestamptz not null default now()
);

alter table public.endpoint_health enable row level security;

drop policy if exists "authenticated users can read endpoint_health" on public.endpoint_health;

create policy "authenticated users can read endpoint_health"
  on public.endpoint_health
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: all writes go
-- through POST /api/agents/heartbeat (service role, API-token-
-- authenticated agent calls only), same access model as endpoints itself.

alter publication supabase_realtime add table public.endpoint_health;

-- ---------------------------------------------------------------------
-- remote_commands: admin-issued single-endpoint remote actions.
--
-- Design notes:
--   * command_type mirrors the task spec's exact list. lock_workstation/
--     restart_endpoint/shutdown_endpoint/restart_agent are disruptive-ish
--     actions; restart_endpoint and shutdown_endpoint specifically require
--     explicit confirmation in the admin UI (a modal, not just a button --
--     see the frontend milestone) given how disruptive they are, but that
--     confirmation is a frontend/UX concern, not something this schema
--     enforces -- the backend route accepts any valid command_type from
--     an admin+ caller regardless.
--   * status starts 'pending' on insert, moves to 'acknowledged' when the
--     agent's command-poll loop picks it up (proves the agent saw it,
--     distinct from having finished executing it), then 'completed' or
--     'failed' once execution actually finishes. This mirrors the same
--     "don't report success for something that didn't happen" discipline
--     as policy_acknowledgments/print_events' outcome field -- the agent
--     only marks 'completed' after real confirmation the action ran,
--     never optimistically on receipt.
--   * result is nullable free text -- a human-readable outcome summary
--     (e.g. collect_logs' file size/line count/path, or an error message
--     for a 'failed' command). Not structured/typed for v1; if a future
--     milestone needs to parse results programmatically, revisit then.
--   * requested_by references profiles (the admin who issued it), not
--     auth.users directly, matching how the rest of this schema
--     attributes actions to an app-level identity with a role attached.
--     on delete set null rather than cascade: deleting the admin account
--     later shouldn't delete the audit trail of commands they issued.
--   * No excluded_group_id / target_type polymorphism here unlike
--     policies -- remote_commands is explicitly single-endpoint only for
--     v1 (see the milestone's "Out of scope": no bulk/scheduled commands
--     across multiple endpoints), so endpoint_id is a plain required FK,
--     not a policy-style target.
--   * RLS: read access same authenticated + role/MFA-aware pattern as
--     everything else. Insert is admin+ only via Express (POST
--     /api/endpoints/:id/commands), matching policies' write gating.
--     Status/result updates only ever come from the agent's own token-
--     authenticated poll/ack calls, same access model as
--     policy_acknowledgments.
--   * Realtime enabled: the frontend milestone explicitly wants "realtime
--     updates" for command status, same rationale as endpoint_health
--     above.

create table if not exists public.remote_commands (
  id             uuid primary key default gen_random_uuid(),
  endpoint_id    uuid not null references public.endpoints (id) on delete cascade,
  command_type   text not null check (command_type in (
                   'restart_agent', 'refresh_policy', 'collect_logs',
                   'force_scan', 'lock_workstation', 'restart_endpoint',
                   'shutdown_endpoint'
                 )),
  requested_by   uuid references public.profiles (id) on delete set null,
  requested_at   timestamptz not null default now(),
  status         text not null default 'pending' check (status in (
                   'pending', 'acknowledged', 'completed', 'failed'
                 )),
  result         text
);

create index if not exists remote_commands_requested_at_idx on public.remote_commands (requested_at desc);
create index if not exists remote_commands_endpoint_id_idx on public.remote_commands (endpoint_id, requested_at desc);
create index if not exists remote_commands_status_idx on public.remote_commands (status);

alter table public.remote_commands enable row level security;

drop policy if exists "authenticated users can read remote_commands" on public.remote_commands;

create policy "authenticated users can read remote_commands"
  on public.remote_commands
  for select
  to authenticated
  using (public.session_meets_role_requirements());

alter publication supabase_realtime add table public.remote_commands;