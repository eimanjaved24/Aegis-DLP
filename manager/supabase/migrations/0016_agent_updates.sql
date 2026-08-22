-- Endpoint DLP - Round 3, Part A: automatic agent updates (spec section Q).
--
-- NOTE ON NUMBERING: originally written as 0015 before Affaf's remote-
-- actions + health monitoring branch (0015_agent_health_and_commands.sql)
-- merged into main first and claimed that slot -- renumbered to 0016
-- after pulling main. If another branch also claimed 0016 in the
-- meantime, resolve before merging (same situation 0015's own header
-- flags re: 0012).
--
-- Design notes:
--   * Targeting reuses policies' polymorphic target_type/target_id pattern
--     (migration 0006) rather than inventing a new shape: target_type in
--     ('all', 'device', 'group'), target_id populated only for 'device'/
--     'group'. This is the same "staged rollout" mechanism as policy
--     targeting -- an admin scopes a build to specific endpoints/groups
--     instead of forcing it fleet-wide, per the round3 brief. No DB-level
--     FK on target_id since it points at endpoints.id or
--     endpoint_groups.id depending on target_type; Express validates the
--     referenced row exists on create (see routes/agentBuilds.js), same
--     as policies.js already does.
--   * sha256_hash + signature are what the agent verifies before install
--     (see agent/UpdateWorker.cs). The Ed25519 keypair itself is NOT
--     stored here: the private key never touches this database (it signs
--     builds out-of-band, at upload time, from an admin-held key), and
--     the public key is baked into the agent's own config rather than
--     fetched at runtime -- fetching it from the same server it's meant
--     to verify would defeat the point. This table only holds the
--     per-build hash + signature the agent checks against that baked-in
--     key.
--   * agent_update_status mirrors policy_acknowledgments' shape (migration
--     0006): one row per (build_id, endpoint_id), upserted as the agent
--     progresses through the install state machine, rather than an
--     append-only log -- a rollout-progress view just needs "where is
--     each endpoint right now for this build", not history. status
--     values: pending (targeted, not yet attempted) -> downloading ->
--     verifying -> installed | failed | rolled_back. Whether the install
--     step itself was simulated or a real binary swap is an
--     agent-side/README concern, not a schema concern -- both paths
--     report the same status values here.
--   * Like alerts (migration 0013), agent_update_status is published to
--     supabase_realtime so the Manager's rollout-progress view updates
--     live as endpoints report in, without polling. agent_builds is NOT
--     published -- same reasoning as incidents: it's an admin fetch,
--     refreshed on demand (builds are created rarely, and the admin's own
--     upload action already triggers a refetch).
--   * RLS follows the same shape as policies/policy_acknowledgments:
--     authenticated + role/MFA-aware read (session_meets_role_
--     requirements(), migration 0005), no insert/update/delete policies
--     for anon/authenticated. All writes go through the Express
--     service-role client -- POST /api/admin/agent-builds (admin+ gated)
--     for agent_builds, and both the admin route and the agent's
--     token-authenticated POST /api/agents/update-status for
--     agent_update_status.

-- ---------------------------------------------------------------------
-- agent_builds
-- ---------------------------------------------------------------------
create table if not exists public.agent_builds (
  id             uuid primary key default gen_random_uuid(),
  version        text not null unique,
  storage_bucket text not null default 'agent-builds',
  storage_path   text not null,
  sha256_hash    text not null,
  signature      text not null,
  target_type    text not null default 'all' check (target_type in ('all', 'device', 'group')),
  target_id      uuid,
  release_notes  text,
  uploaded_by    uuid references public.profiles (id) on delete set null,
  created_at     timestamptz not null default now(),
  constraint agent_builds_target_id_matches_type check (
    (target_type = 'all' and target_id is null) or
    (target_type in ('device', 'group') and target_id is not null)
  )
);

-- Descending on created_at since the Builds page lists newest-first, same
-- rationale as incidents/alerts. target_type/target_id mirrors
-- policies_target_idx -- the update-check route filters candidate builds
-- by whether they target this endpoint, its group, or everyone.
create index if not exists agent_builds_created_at_idx on public.agent_builds (created_at desc);
create index if not exists agent_builds_target_idx on public.agent_builds (target_type, target_id);

alter table public.agent_builds enable row level security;

drop policy if exists "authenticated users can read agent_builds" on public.agent_builds;

create policy "authenticated users can read agent_builds"
  on public.agent_builds
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: all writes go
-- through POST /api/admin/agent-builds (service role, admin+ only).

-- ---------------------------------------------------------------------
-- agent_update_status
-- ---------------------------------------------------------------------
create table if not exists public.agent_update_status (
  build_id      uuid not null references public.agent_builds (id) on delete cascade,
  endpoint_id   uuid not null references public.endpoints (id) on delete cascade,
  status        text not null default 'pending' check (
    status in ('pending', 'downloading', 'verifying', 'installed', 'failed', 'rolled_back')
  ),
  error_message text,
  updated_at    timestamptz not null default now(),
  primary key (build_id, endpoint_id)
);

-- endpoint_id lookup (e.g. "what's this endpoint's current update status")
-- is covered separately from the PK's build_id-leading index, same
-- reasoning as incidents_endpoint_id_idx.
create index if not exists agent_update_status_endpoint_idx on public.agent_update_status (endpoint_id, updated_at desc);
create index if not exists agent_update_status_status_idx on public.agent_update_status (status);

alter table public.agent_update_status enable row level security;

drop policy if exists "authenticated users can read agent_update_status" on public.agent_update_status;

create policy "authenticated users can read agent_update_status"
  on public.agent_update_status
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: written by the
-- Express service-role client only -- POST /api/admin/agent-builds seeds
-- one 'pending' row per targeted endpoint, and the agent's
-- token-authenticated POST /api/agents/update-status upserts status as it
-- progresses.

alter publication supabase_realtime add table public.agent_update_status;