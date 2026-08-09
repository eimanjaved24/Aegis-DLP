-- Endpoint DLP - Milestone 1: agent registration
--
-- Design notes:
--   * `endpoints` holds everything the admin console is allowed to read.
--     The anon key gets a read-only RLS policy on this table.
--   * `api_token_hash` is deliberately kept in a SEPARATE table
--     (`endpoint_secrets`) with NO RLS policy for anon/authenticated, so a
--     leaked/browsed anon key can never even see token hashes, let alone
--     tokens. Only the service_role key (used by the Express server) can
--     read/write it, since service_role bypasses RLS entirely.
--   * All writes to either table happen through the Express API using the
--     service role key. The anon key never gets INSERT/UPDATE/DELETE.

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------------
-- endpoints: public-safe, dashboard-readable columns
-- ---------------------------------------------------------------------
create table if not exists public.endpoints (
  id                  uuid primary key default gen_random_uuid(),
  hostname            text not null,
  os_version          text,
  agent_version       text,
  device_guid         uuid not null unique,
  ip_address          text,
  status              text not null default 'offline' check (status in ('online', 'offline')),
  first_registered_at timestamptz not null default now(),
  last_seen_at        timestamptz
);

create index if not exists endpoints_status_idx on public.endpoints (status);

-- ---------------------------------------------------------------------
-- endpoint_secrets: server-only. Never exposed to anon/authenticated.
-- ---------------------------------------------------------------------
create table if not exists public.endpoint_secrets (
  endpoint_id    uuid primary key references public.endpoints (id) on delete cascade,
  api_token_hash text not null
);

create index if not exists endpoint_secrets_token_hash_idx on public.endpoint_secrets (api_token_hash);

-- ---------------------------------------------------------------------
-- Row Level Security
-- ---------------------------------------------------------------------
alter table public.endpoints enable row level security;
alter table public.endpoint_secrets enable row level security;

-- Dashboard (anon key) can read endpoint status/metadata, nothing else.
-- No insert/update/delete policy exists for anon, so those are denied by
-- default. service_role bypasses RLS entirely and is used by the Express
-- API for all writes.
create policy "anon can read endpoints"
  on public.endpoints
  for select
  to anon
  using (true);

-- endpoint_secrets intentionally has zero policies for anon/authenticated:
-- RLS defaults to deny-all in the absence of a matching policy.

-- ---------------------------------------------------------------------
-- Realtime: let the frontend subscribe to live changes on endpoints.
-- ---------------------------------------------------------------------
alter publication supabase_realtime add table public.endpoints;

-- ---------------------------------------------------------------------
-- register_agent(): atomic upsert used by POST /api/agents/register.
--
-- Called by the Express server with the service role key. If device_guid
-- already exists (e.g. agent reinstalled or lost its local config), the
-- existing row is updated in place and a fresh token hash is stored,
-- invalidating whatever token was issued before.
-- ---------------------------------------------------------------------
create or replace function public.register_agent(
  p_hostname       text,
  p_os_version     text,
  p_agent_version  text,
  p_device_guid    uuid,
  p_ip_address     text,
  p_api_token_hash text
)
returns public.endpoints
language plpgsql
security invoker
as $$
declare
  v_endpoint public.endpoints;
begin
  insert into public.endpoints (hostname, os_version, agent_version, device_guid, ip_address, status, last_seen_at)
  values (p_hostname, p_os_version, p_agent_version, p_device_guid, p_ip_address, 'online', now())
  on conflict (device_guid) do update
    set hostname      = excluded.hostname,
        os_version    = excluded.os_version,
        agent_version = excluded.agent_version,
        ip_address    = excluded.ip_address,
        status        = 'online',
        last_seen_at  = now()
  returning * into v_endpoint;

  insert into public.endpoint_secrets (endpoint_id, api_token_hash)
  values (v_endpoint.id, p_api_token_hash)
  on conflict (endpoint_id) do update
    set api_token_hash = excluded.api_token_hash;

  return v_endpoint;
end;
$$;

-- service_role already bypasses RLS and has EXECUTE on all functions by
-- default; anon/authenticated are revoked explicitly for defense in depth.
revoke all on function public.register_agent from public, anon, authenticated;
grant execute on function public.register_agent to service_role;
