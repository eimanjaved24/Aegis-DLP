-- Endpoint DLP - Milestone 3: logged-in user
--
-- Design notes:
--   * The agent runs as a Windows Service under LocalSystem, so
--     Environment.UserName always reports "SYSTEM" -- the agent resolves
--     the actual interactive user via a WTS session query instead (see
--     agent/Services/LoggedInUserResolver.cs) and sends it as
--     logged_in_user on both register and heartbeat. It's null when no
--     one is logged in at the console.
--   * register_agent()'s signature changes (new p_logged_in_user
--     parameter), so the old overload is dropped first rather than left
--     alongside a same-named function with a different arg list.

alter table public.endpoints
  add column if not exists logged_in_user text;

drop function if exists public.register_agent(text, text, text, uuid, text, text);

create or replace function public.register_agent(
  p_hostname       text,
  p_os_version     text,
  p_agent_version  text,
  p_device_guid    uuid,
  p_ip_address     text,
  p_logged_in_user text,
  p_api_token_hash text
)
returns public.endpoints
language plpgsql
security invoker
as $$
declare
  v_endpoint public.endpoints;
begin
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

  insert into public.endpoint_secrets (endpoint_id, api_token_hash)
  values (v_endpoint.id, p_api_token_hash)
  on conflict (endpoint_id) do update
    set api_token_hash = excluded.api_token_hash;

  return v_endpoint;
end;
$$;

revoke all on function public.register_agent from public, anon, authenticated;
grant execute on function public.register_agent to service_role;
