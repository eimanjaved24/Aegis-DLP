-- Endpoint DLP - Milestone 4: enrollment codes, groups, display name
--
-- Design notes:
--   * enrollment_codes closes a real gap from milestone 1: previously an
--     agent minted its own device_guid and registered itself unsolicited,
--     with nothing proving it was an authorized device. Now register_agent
--     requires a valid, unused, unexpired code and consumes it atomically
--     in the same transaction as the insert (row-locked via `for update`,
--     so two devices racing the same code can't both win).
--   * enrollment_codes has NO RLS policy for anon/authenticated -- same
--     pattern as endpoint_secrets -- since a leaked code lets someone
--     enroll a rogue device. Only the service_role (Express) can read/
--     write it.
--   * endpoint_groups replaces the free-text group_name column from
--     milestone 2 with a normalized table + group_id FK, so groups can be
--     renamed/deleted from one place instead of drifting per-row strings.
--     It's public-safe (just names), so it gets the same anon-read-only
--     policy as endpoints.
--   * display_name replaces admin-editable hostname: hostname is
--     overwritten by every register/heartbeat from the real machine, so an
--     admin rename there was silently clobbered on the next check-in.
--     display_name is manager-only and never sent to or read by the agent;
--     the UI falls back to hostname when it's unset.
--   * admin_add_endpoint() is dropped: it let an admin fabricate an
--     endpoint + token disconnected from any real device, which is the
--     same class of gap enrollment codes just closed for self-registration.
--     All endpoint creation now flows through POST /api/agents/register.

-- ---------------------------------------------------------------------
-- enrollment_codes
-- ---------------------------------------------------------------------
create table if not exists public.enrollment_codes (
  id                   uuid primary key default gen_random_uuid(),
  code                 text not null unique,
  created_at           timestamptz not null default now(),
  expires_at           timestamptz not null default (now() + interval '24 hours'),
  used_at              timestamptz,
  used_by_endpoint_id  uuid references public.endpoints (id) on delete set null
);

alter table public.enrollment_codes enable row level security;
-- No policies for anon/authenticated: RLS defaults to deny-all. Only
-- service_role (bypasses RLS) can generate/validate/consume codes.

-- ---------------------------------------------------------------------
-- endpoint_groups
-- ---------------------------------------------------------------------
create table if not exists public.endpoint_groups (
  id          uuid primary key default gen_random_uuid(),
  name        text not null unique,
  created_at  timestamptz not null default now()
);

alter table public.endpoint_groups enable row level security;

create policy "anon can read endpoint_groups"
  on public.endpoint_groups
  for select
  to anon
  using (true);

alter publication supabase_realtime add table public.endpoint_groups;

-- ---------------------------------------------------------------------
-- endpoints: display_name + group_id (replaces free-text group_name)
-- ---------------------------------------------------------------------
alter table public.endpoints
  add column if not exists display_name text;

alter table public.endpoints
  add column if not exists group_id uuid references public.endpoint_groups (id) on delete set null;

create index if not exists endpoints_group_id_idx on public.endpoints (group_id);

drop index if exists endpoints_group_name_idx;

alter table public.endpoints
  drop column if exists group_name;

-- ---------------------------------------------------------------------
-- admin_add_endpoint(): superseded by enrollment-code-gated registration.
-- ---------------------------------------------------------------------
drop function if exists public.admin_add_endpoint(text, text, uuid, text);

-- ---------------------------------------------------------------------
-- register_agent(): now requires an enrollment code.
-- ---------------------------------------------------------------------
drop function if exists public.register_agent(text, text, text, uuid, text, text, text);

create or replace function public.register_agent(
  p_hostname        text,
  p_os_version      text,
  p_agent_version   text,
  p_device_guid     uuid,
  p_ip_address      text,
  p_logged_in_user  text,
  p_enrollment_code text,
  p_api_token_hash  text
)
returns public.endpoints
language plpgsql
security invoker
as $$
declare
  v_endpoint public.endpoints;
  v_code public.enrollment_codes;
begin
  if p_enrollment_code is null or length(trim(p_enrollment_code)) = 0 then
    raise exception 'enrollment code is required';
  end if;

  select * into v_code
  from public.enrollment_codes
  where code = p_enrollment_code
  for update;

  if not found then
    raise exception 'invalid enrollment code';
  end if;
  if v_code.used_at is not null then
    raise exception 'enrollment code has already been used';
  end if;
  if v_code.expires_at < now() then
    raise exception 'enrollment code has expired';
  end if;

  insert into public.endpoints (hostname, os_version, agent_version, device_guid, ip_address, logged_in_user, status, last_seen_at)
  values (p_hostname, p_os_version, p_agent_version, p_device_guid, p_ip_address, p_logged_in_user, 'online', now())
  on conflict (device_guid) do update
    set hostname       = excluded.hostname,
        os_version     = excluded.os_version,
        agent_version  = excluded.agent_version,
        ip_address     = excluded.ip_address,
        logged_in_user = excluded.logged_in_user,
        status         = 'online',
        last_seen_at   = now()
  returning * into v_endpoint;

  update public.enrollment_codes
  set used_at = now(),
      used_by_endpoint_id = v_endpoint.id
  where id = v_code.id;

  insert into public.endpoint_secrets (endpoint_id, api_token_hash)
  values (v_endpoint.id, p_api_token_hash)
  on conflict (endpoint_id) do update
    set api_token_hash = excluded.api_token_hash;

  return v_endpoint;
end;
$$;

revoke all on function public.register_agent from public, anon, authenticated;
grant execute on function public.register_agent to service_role;
