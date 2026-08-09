-- Endpoint DLP - Milestone 2: endpoint management (add/remove/rename/group)
--
-- Design notes:
--   * `group_name` is a free-text label the admin console lets admins filter
--     and organize endpoints by. It's just another public-safe column, so it
--     falls under the existing "anon can read endpoints" policy.
--   * admin_add_endpoint() mirrors register_agent()'s pattern (atomic
--     endpoint + secret insert via the service role) but is used when an
--     admin manually pre-provisions an endpoint from the console, before any
--     agent has checked in. The endpoint starts 'offline' with no
--     last_seen_at -- it only goes 'online' once the real agent registers
--     or heartbeats with the issued token.

alter table public.endpoints
  add column if not exists group_name text;

create index if not exists endpoints_group_name_idx on public.endpoints (group_name);

create or replace function public.admin_add_endpoint(
  p_hostname       text,
  p_group_name     text,
  p_device_guid    uuid,
  p_api_token_hash text
)
returns public.endpoints
language plpgsql
security invoker
as $$
declare
  v_endpoint public.endpoints;
begin
  insert into public.endpoints (hostname, group_name, device_guid, status)
  values (p_hostname, p_group_name, p_device_guid, 'offline')
  returning * into v_endpoint;

  insert into public.endpoint_secrets (endpoint_id, api_token_hash)
  values (v_endpoint.id, p_api_token_hash);

  return v_endpoint;
end;
$$;

revoke all on function public.admin_add_endpoint from public, anon, authenticated;
grant execute on function public.admin_add_endpoint to service_role;
