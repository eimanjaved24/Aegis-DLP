-- ============================================================================
-- 0043: Network monitoring, Phase 1 -- connection / DNS metadata, connection
--       tracking, detections, risk, telemetry health
-- ============================================================================
--
-- Metadata only (who connected where, when, which protocol / process, which
-- names were resolved). No packets, payloads, byte counts or HTTP / TLS
-- contents are collected or accepted. Monitoring and alerting only: nothing
-- here blocks traffic. See docs/network-monitoring.md.
--
-- Policy type monitor_network with policies.network_config (all optional):
--   poll_interval_seconds 5-300 (15) · protocols [tcp, udp] · include_loopback (false)
--   include_listeners (true) · etw_connections (true) · dns_monitoring (true)
--   process_paths (false) · blocked_ips / allowed_ips (IP or CIDR, <= 500)
--   blocked_domains / allowed_domains (host names, <= 500) · suspicious_ports
--   (<= 100) · sensitive_processes / excluded_processes (<= 200 names)
--   threat_intel (true) · max_new_connections_per_minute 10-100000 (120)
--   failed_attempts_threshold 2-1000 (5) · event_rate_limit_per_minute
--   60-100000 (600) · alert_min_risk 0-100 (50) · retention_days 1-365 (30)
--   An entry in both the blocked and the allowed list is refused.
--
-- network_events: one row per agent event (event_id unique).
-- network_connections: latest state per (endpoint, connection_key), kept by trigger.
-- network_health: latest telemetry health per endpoint.
-- incidents.source gains 'network'.
--
-- Additive and idempotent; no earlier migration is modified.

-- ---------------------------------------------------------------------
-- Policy type and network_config
-- ---------------------------------------------------------------------
alter table public.policies drop constraint if exists policies_type_check;
alter table public.policies add constraint policies_type_check check (
  type in (
    'block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url',
    'monitor_clipboard', 'block_sensitive_clipboard', 'detect_screen_text',
    'monitor_printing', 'block_sensitive_printing',
    'monitor_usb_devices', 'block_usb_devices',
    'monitor_bluetooth_devices', 'block_bluetooth_devices',
    'monitor_browser_uploads',
    'monitor_network'
  )
);

alter table public.policies add column if not exists network_config jsonb;

-- An IP or CIDR the way the API stores it (canonical, lowercase).
create or replace function public.network_cidr_list_is_valid(v jsonb, max_items int)
returns boolean
language plpgsql
immutable
as $$
declare
  e jsonb;
begin
  if jsonb_typeof(v) <> 'array' or jsonb_array_length(v) > max_items then
    return false;
  end if;
  for e in select * from jsonb_array_elements(v) loop
    if jsonb_typeof(e) <> 'string' or char_length(e #>> '{}') > 64 then
      return false;
    end if;
    begin
      perform (e #>> '{}')::cidr;
    exception when others then
      return false;
    end;
  end loop;
  return true;
end;
$$;

create or replace function public.network_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k = 'poll_interval_seconds' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 5 and 300
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            when k = 'protocols' then public.usb_string_list_is_valid(cfg -> k, '^(tcp|udp)$', 2) and jsonb_array_length(cfg -> k) > 0
            when k in ('include_loopback', 'include_listeners', 'etw_connections', 'dns_monitoring', 'process_paths', 'threat_intel')
              then jsonb_typeof(cfg -> k) = 'boolean'
            when k in ('blocked_ips', 'allowed_ips') then public.network_cidr_list_is_valid(cfg -> k, 500)
            when k in ('blocked_domains', 'allowed_domains') then
              public.usb_string_list_is_valid(cfg -> k, '^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$', 500)
            when k = 'suspicious_ports' then jsonb_typeof(cfg -> k) = 'array' and jsonb_array_length(cfg -> k) <= 100
              and (select bool_and(jsonb_typeof(p) = 'number' and (p #>> '{}')::numeric between 1 and 65535
                                   and (p #>> '{}')::numeric = trunc((p #>> '{}')::numeric))
                   from jsonb_array_elements(cfg -> k) p) is not false
            when k in ('sensitive_processes', 'excluded_processes') then
              public.usb_string_list_is_valid(cfg -> k, '^[a-z0-9 ._()+-]{1,128}$', 200)
            when k = 'max_new_connections_per_minute' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 10 and 100000
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            when k = 'failed_attempts_threshold' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 2 and 1000
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            when k = 'event_rate_limit_per_minute' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 60 and 100000
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            when k = 'alert_min_risk' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 0 and 100
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            when k = 'retention_days' then jsonb_typeof(cfg -> k) = 'number' and (cfg ->> k)::numeric between 1 and 365
              and (cfg ->> k)::numeric = trunc((cfg ->> k)::numeric)
            else false
          end) from jsonb_object_keys(cfg) as k) is not false
    and not exists (
      select 1 from jsonb_array_elements_text(coalesce(cfg -> 'blocked_ips', '[]'::jsonb)) b
      join jsonb_array_elements_text(coalesce(cfg -> 'allowed_ips', '[]'::jsonb)) a on a::cidr = b::cidr)
    and not exists (
      select 1 from jsonb_array_elements_text(coalesce(cfg -> 'blocked_domains', '[]'::jsonb)) b
      join jsonb_array_elements_text(coalesce(cfg -> 'allowed_domains', '[]'::jsonb)) a on a = b);
$$;

alter table public.policies drop constraint if exists policies_network_config_shape;
alter table public.policies add constraint policies_network_config_shape check (
  network_config is null or (type = 'monitor_network' and public.network_config_is_valid(network_config))
);

-- ---------------------------------------------------------------------
-- incidents.source: full list restated (0040), plus 'network'
-- ---------------------------------------------------------------------
alter table public.incidents drop constraint if exists incidents_source_check;
alter table public.incidents add constraint incidents_source_check check (
  source in (
    'usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery',
    'screen_text', 'phishing_email', 'bluetooth', 'network'
  )
);

-- ---------------------------------------------------------------------
-- network_events
-- ---------------------------------------------------------------------
create or replace function public.network_detections_are_valid(v jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array' and jsonb_array_length(v) <= 8
    and (select bool_and(jsonb_typeof(d) = 'object' and (select count(*) from jsonb_object_keys(d)) = 4
                         and (d ->> 'rule_id') in ('NET-BLOCKED-IP', 'NET-BLOCKED-DOMAIN', 'NET-THREAT-INTEL', 'NET-SUSPICIOUS-PORT',
                                                   'NET-SENSITIVE-PROCESS', 'NET-HIGH-RATE', 'NET-REPEATED-FAILURE')
                         and (d ->> 'severity') in ('low', 'medium', 'high')
                         and char_length(d ->> 'reason') between 1 and 200
                         and char_length(d ->> 'evidence') between 1 and 300)
         from jsonb_array_elements(v) d) is not false;
$$;

-- Like bluetooth_risk_factors_are_valid, but the score:clamp factor may be
-- as low as -300 (several rules on one event can sum past 100).
create or replace function public.network_risk_factors_are_valid(v jsonb, p_score int)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array'
    and jsonb_array_length(v) <= 16
    and (select bool_and(jsonb_typeof(f) = 'object'
                         and (f ->> 'code') ~ '^[a-z_]{1,24}:[a-z0-9_]{1,40}$'
                         and jsonb_typeof(f -> 'points') = 'number' and (f ->> 'points')::int between -300 and 100
                         and ((f ->> 'points')::int >= 0 or (f ->> 'code') = 'score:clamp')
                         and char_length(f ->> 'description') between 1 and 160
                         and (select count(*) from jsonb_object_keys(f)) = 3)
           from jsonb_array_elements(v) as f) is not false
    and coalesce((select sum((f ->> 'points')::int) from jsonb_array_elements(v) as f), 0) = p_score;
$$;

create table if not exists public.network_events (
  id                    uuid primary key default gen_random_uuid(),
  endpoint_id           uuid not null references public.endpoints (id) on delete cascade,
  event_id              uuid not null unique,
  schema_version        int not null check (schema_version = 1),
  event_type            text not null check (event_type in ('connection_observed', 'connection_state_changed', 'connection_closed',
                                                            'udp_endpoint_observed', 'udp_endpoint_closed', 'dns_query')),
  source_type           text not null check (source_type in ('connection_table', 'etw_kernel_network', 'etw_dns_client')),
  observed_at           timestamptz not null,
  received_at           timestamptz not null default now(),
  connection_key        text check (connection_key ~ '^nc-[0-9a-f]{24}$'),
  protocol              text check (protocol in ('tcp', 'udp')),
  address_family        text check (address_family in ('ipv4', 'ipv6')),
  local_ip              inet,
  local_port            int check (local_port between 0 and 65535),
  local_scope           text check (local_scope in ('loopback', 'link_local', 'private', 'public', 'unspecified', 'multicast')),
  remote_ip             inet,
  remote_port           int check (remote_port between 0 and 65535),
  remote_scope          text check (remote_scope in ('loopback', 'link_local', 'private', 'public', 'unspecified', 'multicast')),
  remote_domain         text check (char_length(remote_domain) <= 253),
  tcp_state             text check (tcp_state in ('closed', 'listen', 'syn_sent', 'syn_received', 'established', 'fin_wait1', 'fin_wait2',
                                                  'close_wait', 'closing', 'last_ack', 'time_wait', 'delete_tcb', 'unknown')),
  previous_state        text,
  direction             text check (direction in ('outbound', 'inbound', 'listen', 'unknown')),
  closed_basis          text check (closed_basis in ('observed', 'inferred')),
  baseline              boolean,
  first_seen_at         timestamptz,
  last_seen_at          timestamptz,
  observation_count     int check (observation_count >= 0),
  sources               text[] check (sources <@ array['connection_table', 'etw_kernel_network', 'etw_dns_client']::text[]),
  process_id            int check (process_id >= 0),
  process_name          text check (char_length(process_name) <= 260),
  process_path          text check (char_length(process_path) <= 1024),
  process_start_time    timestamptz,
  process_status        text not null check (process_status in ('resolved', 'exited', 'access_denied', 'system', 'not_reported', 'unknown')),
  dns_query_name        text check (char_length(dns_query_name) <= 253),
  dns_query_type        text check (dns_query_type ~ '^[A-Z0-9]{1,10}$'),
  dns_status            int,
  dns_response_addresses inet[] check (cardinality(dns_response_addresses) <= 16),
  telemetry_confidence  text not null check (telemetry_confidence in ('high', 'medium', 'low')),
  policy_id             uuid,
  policy_version        text check (char_length(policy_version) <= 64),
  policy_decision       text not null check (policy_decision in ('allow', 'alert')),
  detections            jsonb not null,
  risk_score            int not null check (risk_score between 0 and 100),
  risk_band             text not null check (risk_band in ('low', 'medium', 'high', 'critical')),
  risk_factors          jsonb not null,
  alert                 boolean not null,

  -- Connection events describe a connection; DNS events a lookup -- never a mix.
  constraint network_events_kind_shape check (
    case when event_type = 'dns_query' then
      dns_query_name is not null and protocol is null and local_ip is null and remote_ip is null and connection_key is null
    else
      dns_query_name is null and dns_response_addresses is null and connection_key is not null and protocol is not null
      and address_family is not null and local_ip is not null and local_port is not null and first_seen_at is not null
      and last_seen_at is not null and observation_count is not null
    end
  ),
  -- UDP has no connected peer in the OS tables: never a remote endpoint or TCP state.
  constraint network_events_udp_shape check (protocol is distinct from 'udp'
    or (remote_ip is null and remote_port is null and tcp_state is null and event_type in ('udp_endpoint_observed', 'udp_endpoint_closed'))),
  constraint network_events_tcp_shape check (protocol is distinct from 'tcp'
    or (remote_ip is not null and remote_port is not null and event_type in ('connection_observed', 'connection_state_changed', 'connection_closed'))),
  constraint network_events_closed_shape check ((closed_basis is not null) = (event_type in ('connection_closed', 'udp_endpoint_closed'))),
  constraint network_events_family_shape check (local_ip is null or family(local_ip) = case address_family when 'ipv4' then 4 else 6 end),
  constraint network_events_seen_order check (first_seen_at is null or last_seen_at >= first_seen_at),
  constraint network_events_risk_shape check (
    risk_band = case when risk_score >= 75 then 'critical' when risk_score >= 50 then 'high' when risk_score >= 25 then 'medium' else 'low' end
    and public.network_risk_factors_are_valid(risk_factors, risk_score)
    and public.network_detections_are_valid(detections)
    and (policy_decision = 'alert') = (jsonb_array_length(detections) > 0)
    and (not alert or jsonb_array_length(detections) > 0)
  )
);

create index if not exists network_events_endpoint_idx on public.network_events (endpoint_id, observed_at desc);
create index if not exists network_events_observed_idx on public.network_events (observed_at desc);
create index if not exists network_events_remote_ip_idx on public.network_events (remote_ip, observed_at desc) where remote_ip is not null;
create index if not exists network_events_local_ip_idx on public.network_events (local_ip, observed_at desc) where local_ip is not null;
create index if not exists network_events_remote_port_idx on public.network_events (remote_port, observed_at desc) where remote_port is not null;
create index if not exists network_events_protocol_idx on public.network_events (protocol, observed_at desc);
create index if not exists network_events_process_idx on public.network_events (lower(process_name), observed_at desc);
create index if not exists network_events_risk_idx on public.network_events (risk_score desc, observed_at desc);
create index if not exists network_events_type_idx on public.network_events (event_type, observed_at desc);
create index if not exists network_events_dns_idx on public.network_events (dns_query_name, observed_at desc) where dns_query_name is not null;
create index if not exists network_events_alert_idx on public.network_events (observed_at desc) where alert;

-- ---------------------------------------------------------------------
-- network_connections: latest state per endpoint and connection
-- ---------------------------------------------------------------------
create table if not exists public.network_connections (
  endpoint_id        uuid not null references public.endpoints (id) on delete cascade,
  connection_key     text not null,
  protocol           text not null,
  address_family     text not null,
  local_ip           inet not null,
  local_port         int not null,
  remote_ip          inet,
  remote_port        int,
  remote_scope       text,
  remote_domain      text,
  tcp_state          text,
  direction          text,
  status             text not null check (status in ('open', 'closed')),
  closed_basis       text,
  process_id         int,
  process_name       text,
  first_seen_at      timestamptz not null,
  last_seen_at       timestamptz not null,
  max_risk_score     int not null,
  risk_band          text not null,
  last_event_type    text not null,
  sources            text[] not null,
  updated_at         timestamptz not null default now(),
  primary key (endpoint_id, connection_key)
);

create index if not exists network_connections_status_idx on public.network_connections (status, last_seen_at desc);
create index if not exists network_connections_remote_idx on public.network_connections (remote_ip) where remote_ip is not null;

create or replace function public.track_network_connection()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if new.event_type = 'dns_query' then
    return new;
  end if;
  insert into public.network_connections as c (
    endpoint_id, connection_key, protocol, address_family, local_ip, local_port, remote_ip, remote_port, remote_scope, remote_domain,
    tcp_state, direction, status, closed_basis, process_id, process_name, first_seen_at, last_seen_at, max_risk_score, risk_band,
    last_event_type, sources, updated_at)
  values (
    new.endpoint_id, new.connection_key, new.protocol, new.address_family, new.local_ip, new.local_port, new.remote_ip, new.remote_port,
    new.remote_scope, new.remote_domain, new.tcp_state, new.direction,
    case when new.closed_basis is null then 'open' else 'closed' end, new.closed_basis, new.process_id, new.process_name,
    new.first_seen_at, new.last_seen_at, new.risk_score, new.risk_band, new.event_type, coalesce(new.sources, '{}'), now())
  on conflict (endpoint_id, connection_key) do update set
    tcp_state = coalesce(excluded.tcp_state, c.tcp_state),
    remote_domain = coalesce(excluded.remote_domain, c.remote_domain),
    direction = case when excluded.direction = 'unknown' then c.direction else excluded.direction end,
    status = case when c.status = 'closed' and excluded.status = 'open' and excluded.last_seen_at <= c.last_seen_at then 'closed' else excluded.status end,
    closed_basis = case when excluded.status = 'closed' then excluded.closed_basis else c.closed_basis end,
    process_name = coalesce(excluded.process_name, c.process_name),
    first_seen_at = least(c.first_seen_at, excluded.first_seen_at),
    last_seen_at = greatest(c.last_seen_at, excluded.last_seen_at),
    max_risk_score = greatest(c.max_risk_score, excluded.max_risk_score),
    risk_band = case when excluded.max_risk_score > c.max_risk_score then excluded.risk_band else c.risk_band end,
    last_event_type = excluded.last_event_type,
    sources = (select array_agg(distinct s order by s) from unnest(c.sources || excluded.sources) s),
    updated_at = now();
  return new;
end;
$$;

drop trigger if exists network_events_track on public.network_events;
create trigger network_events_track after insert on public.network_events
  for each row execute function public.track_network_connection();

-- ---------------------------------------------------------------------
-- Incidents: alerting network events
-- ---------------------------------------------------------------------
-- Network alerts are heuristic indicators, not proof of compromise. One
-- incident per alerting event, except that the same rule against the same
-- target from the same endpoint within 10 minutes is not repeated (the agent
-- applies the same cooldown; this guards against resends of new event ids).
create or replace function public.incidentize_network_event()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_incident_id uuid;
  v_summary     text;
  v_severity    text;
  v_target      text;
  v_rules       text;
begin
  if not new.alert then
    return new;
  end if;
  v_target := coalesce(new.dns_query_name, coalesce(new.remote_domain || ' ', '') || coalesce(host(new.remote_ip) || ':' || new.remote_port, ''));
  v_rules := (select string_agg(d ->> 'rule_id', ', ' order by d ->> 'rule_id') from jsonb_array_elements(new.detections) d);
  v_summary := format('Network %s: %s %s%s [%s; risk %s %s]%s',
    case when new.event_type = 'dns_query' then 'lookup' else 'connection' end,
    coalesce(new.process_name, 'unknown process'),
    case when new.event_type = 'dns_query' then 'resolved ' else '-> ' end,
    v_target, v_rules, new.risk_score, new.risk_band,
    ' (heuristic indicator, not proof of compromise).');
  if exists (select 1 from public.incidents i
             where i.endpoint_id = new.endpoint_id and i.source = 'network' and i.summary = v_summary
               and i.created_at > new.observed_at - interval '10 minutes') then
    return new;
  end if;
  v_severity := case new.risk_band when 'critical' then 'critical' when 'high' then 'warning' else 'info' end;
  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (new.endpoint_id, (select id from public.policies where id = new.policy_id), 'network', v_summary, null, 'logged', new.observed_at)
  returning id into v_incident_id;
  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident_id, 'incident_created', 'New incident: ' || v_summary, v_severity, new.observed_at);
  return new;
end;
$$;

drop trigger if exists network_events_incidentize on public.network_events;
create trigger network_events_incidentize after insert on public.network_events
  for each row execute function public.incidentize_network_event();

-- ---------------------------------------------------------------------
-- network_health: latest telemetry health per endpoint
-- ---------------------------------------------------------------------
create table if not exists public.network_health (
  endpoint_id            uuid primary key references public.endpoints (id) on delete cascade,
  reported_at            timestamptz not null,
  monitoring_enabled     boolean not null,
  policy_version         text check (char_length(policy_version) <= 64),
  sources                jsonb not null check (jsonb_typeof(sources) = 'object' and octet_length(sources::text) <= 4096),
  tracked_connections    int not null check (tracked_connections >= 0),
  tcp_connections        int not null check (tcp_connections >= 0),
  udp_endpoints          int not null check (udp_endpoints >= 0),
  queue_depth            int not null check (queue_depth >= 0),
  events_emitted         bigint not null check (events_emitted >= 0),
  events_dropped         bigint not null check (events_dropped >= 0),
  collector_restarts     int not null check (collector_restarts >= 0),
  last_upload_at         timestamptz,
  last_event_at          timestamptz,
  os_version             text check (char_length(os_version) <= 120),
  updated_at             timestamptz not null default now()
);

-- ---------------------------------------------------------------------
-- Retention
-- ---------------------------------------------------------------------
create or replace function public.prune_network_data(p_days int)
returns int
language plpgsql
security definer
set search_path = public
as $$
declare
  n int;
begin
  if p_days is null or p_days < 1 or p_days > 365 then
    raise exception 'retention days must be 1-365';
  end if;
  delete from public.network_events where observed_at < now() - make_interval(days => p_days);
  get diagnostics n = row_count;
  delete from public.network_connections where status = 'closed' and last_seen_at < now() - make_interval(days => p_days);
  return n;
end;
$$;
revoke all on function public.prune_network_data(int) from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- RLS / grants: same as the other event tables.
-- ---------------------------------------------------------------------
alter table public.network_events enable row level security;
drop policy if exists "authenticated users can read network_events" on public.network_events;
create policy "authenticated users can read network_events" on public.network_events for select to authenticated
  using (public.session_meets_role_requirements());
revoke all privileges on table public.network_events from anon;
revoke all privileges on table public.network_events from public;

alter table public.network_connections enable row level security;
drop policy if exists "authenticated users can read network_connections" on public.network_connections;
create policy "authenticated users can read network_connections" on public.network_connections for select to authenticated
  using (public.session_meets_role_requirements());
revoke all privileges on table public.network_connections from anon;
revoke all privileges on table public.network_connections from public;

alter table public.network_health enable row level security;
drop policy if exists "authenticated users can read network_health" on public.network_health;
create policy "authenticated users can read network_health" on public.network_health for select to authenticated
  using (public.session_meets_role_requirements());
revoke all privileges on table public.network_health from anon;
revoke all privileges on table public.network_health from public;
