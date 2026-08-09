-- Endpoint DLP - Milestone 6: policy pipeline (block_usb_storage type only)
--
-- This is a *pipeline* milestone, not real enforcement: the agent logs what
-- it would do, it doesn't block hardware yet. See root README for the full
-- design. Design notes specific to this schema:
--
--   * policies.target_id is a polymorphic reference (endpoints.id when
--     target_type='device', endpoint_groups.id when target_type='group',
--     null when target_type='all') -- no DB-level FK, since one column
--     points at two different tables depending on target_type. Express
--     validates the referenced row actually exists on create/update
--     instead (see routes/policies.js).
--   * type is a plain text check constraint, not an enum, so a future
--     milestone adding e.g. 'block_clipboard' is a one-line ALTER, same
--     spirit as this repo's other extensible check constraints.
--   * Precedence when an endpoint matches multiple policies of the same
--     type (e.g. an 'all' policy and a 'group' policy for the endpoint's
--     group both set block_usb_storage): device-targeted beats
--     group-targeted beats all-targeted; ties break on most-recently-
--     updated. That resolution -- and the resulting "resolved_hash" used
--     for sync-status -- is computed in
--     manager/server/src/lib/policyResolver.js, not in SQL. There are only
--     ever a handful of policies, so resolving in Node keeps the logic in
--     one place shared by GET /api/agents/policy and the sync-status
--     routes, instead of duplicating it as a Postgres function.
--   * policy_acknowledgments is keyed on (endpoint_id, policy_id): the
--     agent only acks the policy that's *effective* (the resolution
--     winner) for each type it received, not ones it fetched but lost to a
--     more specific override. applied_hash is the endpoint's whole
--     resolved-set hash at ack time (the same value on every row written
--     by one ack call, not something specific to that one policy) -- it's
--     what lets sync-status detect "something changed since this endpoint
--     last acked" with a single string comparison instead of re-diffing
--     policy content.
--   * Like endpoints/endpoint_groups, policies gets an authenticated +
--     role/MFA-aware read RLS policy (session_meets_role_requirements(),
--     defined in migration 0005) so the frontend can read + subscribe to
--     it directly with the anon key, same as useEndpoints/useGroups. All
--     writes still only ever happen through the Express service-role
--     client; policy_acknowledgments writes come from the agent's
--     token-authenticated ack call via that same service-role client.

-- ---------------------------------------------------------------------
-- policies
-- ---------------------------------------------------------------------
create table if not exists public.policies (
  id           uuid primary key default gen_random_uuid(),
  name         text not null,
  type         text not null check (type in ('block_usb_storage')),
  enabled      boolean not null default true,
  target_type  text not null check (target_type in ('all', 'device', 'group')),
  target_id    uuid,
  created_by   uuid references public.profiles (id) on delete set null,
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  constraint policies_target_id_matches_type check (
    (target_type = 'all' and target_id is null) or
    (target_type in ('device', 'group') and target_id is not null)
  )
);

create index if not exists policies_target_idx on public.policies (target_type, target_id);

alter table public.policies enable row level security;

drop policy if exists "authenticated users can read policies" on public.policies;

create policy "authenticated users can read policies"
  on public.policies
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: all writes go
-- through POST/PATCH/DELETE /api/policies (service role, admin+ only).

alter publication supabase_realtime add table public.policies;

-- ---------------------------------------------------------------------
-- policy_acknowledgments
-- ---------------------------------------------------------------------
create table if not exists public.policy_acknowledgments (
  endpoint_id     uuid not null references public.endpoints (id) on delete cascade,
  policy_id       uuid not null references public.policies (id) on delete cascade,
  acknowledged_at timestamptz not null default now(),
  applied_hash    text not null,
  primary key (endpoint_id, policy_id)
);

alter table public.policy_acknowledgments enable row level security;

drop policy if exists "authenticated users can read policy_acknowledgments" on public.policy_acknowledgments;

create policy "authenticated users can read policy_acknowledgments"
  on public.policy_acknowledgments
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- No insert/update/delete policies for anon/authenticated: only the
-- Express service-role client (on behalf of the agent's token-
-- authenticated POST /api/agents/policy/ack) writes this table.
