-- ============================================================================
-- 0057: Network monitoring completion -- traffic volume (flows), process user,
--       port-inferred application protocol, DNS attribution evidence,
--       volume rules, network behaviour baselines and anomalies
-- ============================================================================
--
-- Agent events schema_version 2 (version 1 stays valid; on version 1 every
-- new column must be null):
--   process_user / process_user_status        Windows account of the process token
--   remote_domain_basis / _confidence / _candidates / _observed_at
--                                             how remote_domain was attributed (DNS)
--   app_protocol / _basis / _confidence       inferred from the port only ("port_inferred")
--   tls_status                                not_collected | not_applicable: no TLS
--                                             handshake, SNI, certificate or payload is read
--   established_seen                          closed TCP events: was it ever established
--   flow_status / flow_source / flow_counted_since / flow_coverage / flow_basis
--   bytes_sent / bytes_received / segments_sent / segments_received
--   bytes_sent_delta / bytes_received_delta / flow_resets
--                                             TCP extended statistics (per connection,
--                                             since collection was enabled). Null =
--                                             not measured, never zero.
-- New event type connection_flow (periodic volume report, source tcp_estats).
-- New rules NET-LARGE-UPLOAD, NET-SENSITIVE-UPLOAD, NET-PROCESS-VOLUME,
-- NET-REPEATED-HIGH-VOLUME, NET-LARGE-DOWNLOAD. New network_config keys.
--
-- Network behaviour analytics (filled by the manager's opt-in network UEBA
-- job, server/src/lib/network/networkUeba.js):
--   network_destination_history   first / last day a subject reached a destination
--   network_daily_metrics         one value per subject (device | user), UTC day, metric
--   network_baselines             mean / sample stddev over OBSERVED days only
--   network_anomalies             the scored day, with explanation and evidence
--
-- Additive; no earlier migration is modified. Monitoring and alerting only.

-- ---------------------------------------------------------------------
-- network_config: the 0043 function restated with the new keys
-- ---------------------------------------------------------------------
-- A JSON integer within [lo, hi].
create or replace function public.network_int_between(v jsonb, lo numeric, hi numeric)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'number' and (v #>> '{}')::numeric between lo and hi
    and (v #>> '{}')::numeric = trunc((v #>> '{}')::numeric);
$$;

create or replace function public.network_config_is_valid(cfg jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(cfg) = 'object'
    and (select bool_and(
          case
            when k = 'poll_interval_seconds' then public.network_int_between(cfg -> k, 5, 300)
            when k = 'protocols' then public.usb_string_list_is_valid(cfg -> k, '^(tcp|udp)$', 2) and jsonb_array_length(cfg -> k) > 0
            when k in ('include_loopback', 'include_listeners', 'etw_connections', 'dns_monitoring', 'process_paths', 'threat_intel', 'flow_statistics')
              then jsonb_typeof(cfg -> k) = 'boolean'
            when k in ('blocked_ips', 'allowed_ips') then public.network_cidr_list_is_valid(cfg -> k, 500)
            when k in ('blocked_domains', 'allowed_domains') then
              public.usb_string_list_is_valid(cfg -> k, '^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$', 500)
            when k = 'suspicious_ports' then jsonb_typeof(cfg -> k) = 'array' and jsonb_array_length(cfg -> k) <= 100
              and (select bool_and(public.network_int_between(p, 1, 65535)) from jsonb_array_elements(cfg -> k) p) is not false
            when k in ('sensitive_processes', 'excluded_processes') then
              public.usb_string_list_is_valid(cfg -> k, '^[a-z0-9 ._()+-]{1,128}$', 200)
            when k = 'max_new_connections_per_minute' then public.network_int_between(cfg -> k, 10, 100000)
            when k = 'failed_attempts_threshold' then public.network_int_between(cfg -> k, 2, 1000)
            when k = 'event_rate_limit_per_minute' then public.network_int_between(cfg -> k, 60, 100000)
            when k = 'alert_min_risk' then public.network_int_between(cfg -> k, 0, 100)
            when k = 'retention_days' then public.network_int_between(cfg -> k, 1, 365)
            when k = 'flow_report_interval_seconds' then public.network_int_between(cfg -> k, 60, 3600)
            when k = 'flow_max_connections' then public.network_int_between(cfg -> k, 16, 4096)
            when k in ('large_upload_mb', 'sensitive_upload_mb') then public.network_int_between(cfg -> k, 1, 102400)
            when k in ('large_download_mb', 'process_upload_mb_per_hour') then public.network_int_between(cfg -> k, 1, 1048576)
            when k = 'repeated_high_volume_count' then public.network_int_between(cfg -> k, 2, 100)
            else false
          end) from jsonb_object_keys(cfg) as k) is not false
    and not exists (
      select 1 from jsonb_array_elements_text(coalesce(cfg -> 'blocked_ips', '[]'::jsonb)) b
      join jsonb_array_elements_text(coalesce(cfg -> 'allowed_ips', '[]'::jsonb)) a on a::cidr = b::cidr)
    and not exists (
      select 1 from jsonb_array_elements_text(coalesce(cfg -> 'blocked_domains', '[]'::jsonb)) b
      join jsonb_array_elements_text(coalesce(cfg -> 'allowed_domains', '[]'::jsonb)) a on a = b);
$$;

-- ---------------------------------------------------------------------
-- Detections: the 0043 rule list plus the volume rules
-- ---------------------------------------------------------------------
create or replace function public.network_detections_are_valid(v jsonb)
returns boolean
language sql
immutable
as $$
  select jsonb_typeof(v) = 'array' and jsonb_array_length(v) <= 8
    and (select bool_and(jsonb_typeof(d) = 'object' and (select count(*) from jsonb_object_keys(d)) = 4
                         and (d ->> 'rule_id') in ('NET-BLOCKED-IP', 'NET-BLOCKED-DOMAIN', 'NET-THREAT-INTEL', 'NET-SUSPICIOUS-PORT',
                                                   'NET-SENSITIVE-PROCESS', 'NET-HIGH-RATE', 'NET-REPEATED-FAILURE',
                                                   'NET-LARGE-UPLOAD', 'NET-SENSITIVE-UPLOAD', 'NET-PROCESS-VOLUME',
                                                   'NET-REPEATED-HIGH-VOLUME', 'NET-LARGE-DOWNLOAD')
                         and (d ->> 'severity') in ('low', 'medium', 'high')
                         and char_length(d ->> 'reason') between 1 and 200
                         and char_length(d ->> 'evidence') between 1 and 300)
         from jsonb_array_elements(v) d) is not false;
$$;

-- ---------------------------------------------------------------------
-- network_events: schema version 2
-- ---------------------------------------------------------------------
alter table public.network_events
  add column if not exists process_user              text,
  add column if not exists process_user_status       text,
  add column if not exists remote_domain_basis       text,
  add column if not exists remote_domain_confidence  text,
  add column if not exists remote_domain_candidates  int,
  add column if not exists remote_domain_observed_at timestamptz,
  add column if not exists app_protocol              text,
  add column if not exists app_protocol_basis        text,
  add column if not exists app_protocol_confidence   text,
  add column if not exists tls_status                text,
  add column if not exists established_seen          boolean,
  add column if not exists flow_status               text,
  add column if not exists flow_source               text,
  add column if not exists flow_counted_since        timestamptz,
  add column if not exists flow_coverage             text,
  add column if not exists flow_basis                text,
  add column if not exists bytes_sent                bigint,
  add column if not exists bytes_received            bigint,
  add column if not exists segments_sent             bigint,
  add column if not exists segments_received         bigint,
  add column if not exists bytes_sent_delta          bigint,
  add column if not exists bytes_received_delta      bigint,
  add column if not exists flow_resets               int;

alter table public.network_events drop constraint if exists network_events_schema_version_check;
alter table public.network_events add constraint network_events_schema_version_check check (schema_version in (1, 2));

alter table public.network_events drop constraint if exists network_events_event_type_check;
alter table public.network_events add constraint network_events_event_type_check check (event_type in (
  'connection_observed', 'connection_state_changed', 'connection_closed', 'connection_flow',
  'udp_endpoint_observed', 'udp_endpoint_closed', 'dns_query'));

alter table public.network_events drop constraint if exists network_events_source_type_check;
alter table public.network_events add constraint network_events_source_type_check check (source_type in (
  'connection_table', 'etw_kernel_network', 'etw_dns_client', 'tcp_estats'));

alter table public.network_events drop constraint if exists network_events_tcp_shape;
alter table public.network_events add constraint network_events_tcp_shape check (protocol is distinct from 'tcp'
  or (remote_ip is not null and remote_port is not null
      and event_type in ('connection_observed', 'connection_state_changed', 'connection_closed', 'connection_flow')));

alter table public.network_events drop constraint if exists network_events_v2_values;
alter table public.network_events add constraint network_events_v2_values check (
  (process_user is null or char_length(process_user) between 1 and 256)
  and (process_user_status is null or process_user_status in ('resolved', 'access_denied', 'unknown', 'not_available'))
  and (remote_domain_basis is null or remote_domain_basis in ('dns_same_process', 'dns_other_process'))
  and (remote_domain_confidence is null or remote_domain_confidence in ('high', 'medium', 'low'))
  and (remote_domain_candidates is null or remote_domain_candidates between 1 and 4)
  and (app_protocol is null or app_protocol in ('http', 'https', 'dns', 'ssh', 'smtp', 'ftp', 'rdp', 'smb', 'quic', 'unknown'))
  and (app_protocol_basis is null or app_protocol_basis in ('port_inferred', 'none'))
  and (app_protocol_confidence is null or app_protocol_confidence in ('medium', 'low', 'none'))
  and (tls_status is null or tls_status in ('not_collected', 'not_applicable'))
  and (flow_status is null or flow_status in ('measured', 'not_collected', 'access_denied', 'unavailable', 'unsupported'))
  and (flow_source is null or flow_source = 'tcp_estats')
  and (flow_coverage is null or flow_coverage in ('since_first_observation', 'partial'))
  and (flow_basis is null or flow_basis in ('sample', 'last_sample'))
  and coalesce(bytes_sent, 0) >= 0 and coalesce(bytes_received, 0) >= 0
  and coalesce(segments_sent, 0) >= 0 and coalesce(segments_received, 0) >= 0
  and coalesce(bytes_sent_delta, 0) >= 0 and coalesce(bytes_received_delta, 0) >= 0
  and coalesce(flow_resets, 0) >= 0
);

-- A version 1 event carries none of the new fields.
alter table public.network_events drop constraint if exists network_events_v1_shape;
alter table public.network_events add constraint network_events_v1_shape check (schema_version = 2 or (
  num_nonnulls(process_user, process_user_status, remote_domain_basis, remote_domain_confidence, remote_domain_candidates,
               remote_domain_observed_at, app_protocol, app_protocol_basis, app_protocol_confidence, tls_status, established_seen,
               flow_status, flow_source, flow_counted_since, flow_coverage, flow_basis, bytes_sent, bytes_received, segments_sent,
               segments_received, bytes_sent_delta, bytes_received_delta, flow_resets) = 0
  and event_type <> 'connection_flow' and source_type <> 'tcp_estats'));

-- Measured numbers come together, with where they came from; anything else
-- carries no number at all. A flow report is a measured TCP connection.
alter table public.network_events drop constraint if exists network_events_flow_shape;
alter table public.network_events add constraint network_events_flow_shape check (
  (case when flow_status = 'measured' then
     num_nonnulls(flow_source, flow_counted_since, flow_coverage, flow_basis, bytes_sent, bytes_received, segments_sent,
                  segments_received, bytes_sent_delta, bytes_received_delta, flow_resets) = 11
     and protocol = 'tcp'
   else
     num_nonnulls(flow_source, flow_counted_since, flow_coverage, flow_basis, bytes_sent, bytes_received, segments_sent,
                  segments_received, bytes_sent_delta, bytes_received_delta, flow_resets) = 0
   end)
  and (flow_status is null or event_type <> 'dns_query')
  and (protocol is distinct from 'udp' or flow_status is null or flow_status = 'unsupported')
  and ((event_type = 'connection_flow') = (source_type = 'tcp_estats'))
  and (event_type <> 'connection_flow' or (flow_status = 'measured' and flow_basis = 'sample'))
  and (flow_basis is distinct from 'last_sample' or event_type = 'connection_closed')
);

alter table public.network_events drop constraint if exists network_events_evidence_shape;
alter table public.network_events add constraint network_events_evidence_shape check (
  -- domain evidence travels with a domain, all four together
  (num_nonnulls(remote_domain_basis, remote_domain_confidence, remote_domain_candidates, remote_domain_observed_at) in (0, 4))
  and (remote_domain_basis is null or remote_domain is not null)
  -- a protocol guess always says it is one
  and (num_nonnulls(app_protocol, app_protocol_basis, app_protocol_confidence, tls_status) in (0, 4))
  and (app_protocol is null or (app_protocol = 'unknown') = (app_protocol_basis = 'none'))
  and (app_protocol_basis is distinct from 'none' or app_protocol_confidence = 'none')
  and (app_protocol is null or event_type <> 'dns_query')
  -- a user name only when it was resolved
  and (process_user is null or process_user_status = 'resolved')
  and (established_seen is null or event_type = 'connection_closed')
);

create index if not exists network_events_user_idx on public.network_events (lower(process_user), observed_at desc) where process_user is not null;
create index if not exists network_events_app_protocol_idx on public.network_events (app_protocol, observed_at desc) where app_protocol is not null;
create index if not exists network_events_volume_idx on public.network_events (observed_at desc) where flow_status = 'measured';

-- ---------------------------------------------------------------------
-- network_connections: latest volume, protocol and user
-- ---------------------------------------------------------------------
alter table public.network_connections
  add column if not exists process_user             text,
  add column if not exists app_protocol             text,
  add column if not exists app_protocol_confidence  text,
  add column if not exists tls_status               text,
  add column if not exists remote_domain_confidence text,
  add column if not exists established_seen         boolean,
  add column if not exists flow_status              text,
  add column if not exists flow_coverage            text,
  add column if not exists flow_counted_since       timestamptz,
  add column if not exists flow_observed_at         timestamptz,
  add column if not exists bytes_sent               bigint,
  add column if not exists bytes_received           bigint,
  add column if not exists segments_sent            bigint,
  add column if not exists segments_received        bigint;

create or replace function public.track_network_connection()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_measured boolean := new.flow_status = 'measured';
begin
  if new.event_type = 'dns_query' then
    return new;
  end if;
  insert into public.network_connections as c (
    endpoint_id, connection_key, protocol, address_family, local_ip, local_port, remote_ip, remote_port, remote_scope, remote_domain,
    tcp_state, direction, status, closed_basis, process_id, process_name, first_seen_at, last_seen_at, max_risk_score, risk_band,
    last_event_type, sources, updated_at,
    process_user, app_protocol, app_protocol_confidence, tls_status, remote_domain_confidence, established_seen,
    flow_status, flow_coverage, flow_counted_since, flow_observed_at, bytes_sent, bytes_received, segments_sent, segments_received)
  values (
    new.endpoint_id, new.connection_key, new.protocol, new.address_family, new.local_ip, new.local_port, new.remote_ip, new.remote_port,
    new.remote_scope, new.remote_domain, new.tcp_state, new.direction,
    case when new.closed_basis is null then 'open' else 'closed' end, new.closed_basis, new.process_id, new.process_name,
    new.first_seen_at, new.last_seen_at, new.risk_score, new.risk_band, new.event_type, coalesce(new.sources, '{}'), now(),
    new.process_user, new.app_protocol, new.app_protocol_confidence, new.tls_status, new.remote_domain_confidence, new.established_seen,
    new.flow_status, new.flow_coverage, new.flow_counted_since, case when v_measured then new.observed_at end,
    new.bytes_sent, new.bytes_received, new.segments_sent, new.segments_received)
  on conflict (endpoint_id, connection_key) do update set
    tcp_state = coalesce(excluded.tcp_state, c.tcp_state),
    remote_domain = coalesce(excluded.remote_domain, c.remote_domain),
    remote_domain_confidence = case when excluded.remote_domain is not null then excluded.remote_domain_confidence else c.remote_domain_confidence end,
    direction = case when excluded.direction = 'unknown' then c.direction else excluded.direction end,
    status = case when c.status = 'closed' and excluded.status = 'open' and excluded.last_seen_at <= c.last_seen_at then 'closed' else excluded.status end,
    closed_basis = case when excluded.status = 'closed' then excluded.closed_basis else c.closed_basis end,
    process_name = coalesce(excluded.process_name, c.process_name),
    process_user = coalesce(excluded.process_user, c.process_user),
    app_protocol = coalesce(excluded.app_protocol, c.app_protocol),
    app_protocol_confidence = coalesce(excluded.app_protocol_confidence, c.app_protocol_confidence),
    tls_status = coalesce(excluded.tls_status, c.tls_status),
    established_seen = coalesce(excluded.established_seen, c.established_seen),
    first_seen_at = least(c.first_seen_at, excluded.first_seen_at),
    last_seen_at = greatest(c.last_seen_at, excluded.last_seen_at),
    max_risk_score = greatest(c.max_risk_score, excluded.max_risk_score),
    risk_band = case when excluded.max_risk_score > c.max_risk_score then excluded.risk_band else c.risk_band end,
    last_event_type = excluded.last_event_type,
    sources = (select array_agg(distinct s order by s) from unnest(c.sources || excluded.sources) s),
    -- Volume: the most recent MEASURED sample wins (events can arrive out of
    -- order); an unmeasured event never erases a measurement.
    flow_status = case when v_measured or c.flow_status is distinct from 'measured' then coalesce(excluded.flow_status, c.flow_status) else c.flow_status end,
    flow_coverage = case when v_measured and excluded.flow_observed_at >= coalesce(c.flow_observed_at, '-infinity') then excluded.flow_coverage else c.flow_coverage end,
    flow_counted_since = case when v_measured and excluded.flow_observed_at >= coalesce(c.flow_observed_at, '-infinity') then excluded.flow_counted_since else c.flow_counted_since end,
    bytes_sent = case when v_measured and excluded.flow_observed_at >= coalesce(c.flow_observed_at, '-infinity') then excluded.bytes_sent else c.bytes_sent end,
    bytes_received = case when v_measured and excluded.flow_observed_at >= coalesce(c.flow_observed_at, '-infinity') then excluded.bytes_received else c.bytes_received end,
    segments_sent = case when v_measured and excluded.flow_observed_at >= coalesce(c.flow_observed_at, '-infinity') then excluded.segments_sent else c.segments_sent end,
    segments_received = case when v_measured and excluded.flow_observed_at >= coalesce(c.flow_observed_at, '-infinity') then excluded.segments_received else c.segments_received end,
    flow_observed_at = greatest(c.flow_observed_at, excluded.flow_observed_at),
    updated_at = now();
  return new;
end;
$$;

create index if not exists network_connections_volume_idx on public.network_connections (bytes_sent desc nulls last) where bytes_sent is not null;

-- ---------------------------------------------------------------------
-- Health: number of connections with counters enabled
-- ---------------------------------------------------------------------
alter table public.network_health add column if not exists flows_measured int check (flows_measured >= 0);

-- ---------------------------------------------------------------------
-- Network behaviour analytics
-- ---------------------------------------------------------------------
-- A person's account the way UEBA names users (identity.js): trimmed,
-- whitespace collapsed, lower-cased. Built-in service identities and
-- per-session system accounts are the machine, not a person: null.
create or replace function public.network_user_subject(p_user text)
returns text
language sql
immutable
as $$
  select case
    when v is null or v = '' or char_length(v) > 128 then null
    when v in ('system', 'local service', 'network service') then null
    -- starts_with, not LIKE: in a LIKE pattern the backslash is the escape character
    when starts_with(v, 'nt authority\') or starts_with(v, 'window manager\') or starts_with(v, 'font driver host\')
      or starts_with(v, 'nt service\') or starts_with(v, 'iis apppool\') or starts_with(v, 'nt virtual machine\') then null
    else v
  end
  from (select lower(btrim(regexp_replace(p_user, '\s+', ' ', 'g'))) as v) x;
$$;

create table if not exists public.network_destination_history (
  subject_type   text not null check (subject_type in ('device', 'user')),
  subject_key    text not null check (char_length(subject_key) between 1 and 128),
  destination    text not null check (char_length(destination) between 1 and 253),
  first_seen_day date not null,
  last_seen_day  date not null,
  primary key (subject_type, subject_key, destination),
  check (last_seen_day >= first_seen_day)
);

create table if not exists public.network_daily_metrics (
  subject_type text not null check (subject_type in ('device', 'user')),
  subject_key  text not null check (char_length(subject_key) between 1 and 128),
  endpoint_id  uuid references public.endpoints (id) on delete cascade,
  day          date not null,
  metric       text not null check (metric in ('bytes_sent', 'bytes_received', 'outbound_share', 'connections', 'distinct_destinations',
                                               'new_destinations', 'distinct_processes', 'failed_connections', 'alerts')),
  -- null: not measured that day (e.g. no flow counters) -- never a zero
  value        double precision check (value >= 0),
  computed_at  timestamptz not null default now(),
  primary key (subject_type, subject_key, day, metric),
  check ((subject_type = 'device') = (endpoint_id is not null))
);
create index if not exists network_daily_metrics_day_idx on public.network_daily_metrics (day desc);

create table if not exists public.network_baselines (
  subject_type   text not null check (subject_type in ('device', 'user')),
  subject_key    text not null check (char_length(subject_key) between 1 and 128),
  metric         text not null,
  as_of_day      date not null,
  status         text not null check (status in ('ready', 'insufficient')),
  mean           double precision,
  stddev         double precision check (stddev >= 0),
  sample_count   int not null check (sample_count >= 0),
  window_start   date not null,
  window_end     date not null,
  computed_at    timestamptz not null default now(),
  primary key (subject_type, subject_key, metric, as_of_day),
  check (window_end >= window_start and window_end < as_of_day),
  check ((status = 'ready') = (mean is not null and stddev is not null))
);

create table if not exists public.network_anomalies (
  id                  uuid primary key default gen_random_uuid(),
  subject_type        text not null check (subject_type in ('device', 'user')),
  subject_key         text not null check (char_length(subject_key) between 1 and 128),
  endpoint_id         uuid references public.endpoints (id) on delete cascade,
  day                 date not null,
  metric              text not null,
  observed_value      double precision not null,
  baseline_mean       double precision,
  baseline_stddev     double precision,
  sample_count        int,
  z_score             double precision,
  primary_score       double precision,
  method              text,
  anomaly_level       text not null check (anomaly_level in ('NORMAL', 'SUSPICIOUS', 'ANOMALOUS', 'INSUFFICIENT_DATA', 'ZERO_VARIANCE', 'INVALID_INPUT')),
  direction           text check (direction in ('above', 'below', 'equal')),
  -- counted: an increase (or a two-sided metric) above the metric's floor
  counted             boolean not null,
  not_counted_reason  text check (not_counted_reason in ('decrease', 'below_floor', 'not_anomalous', 'insufficient_baseline')),
  explanation         text not null check (char_length(explanation) between 1 and 600),
  evidence            jsonb not null default '{}'::jsonb check (jsonb_typeof(evidence) = 'object' and octet_length(evidence::text) <= 8192),
  ueba_activity_type  text,
  ueba_forwarded_at   timestamptz,
  incident_id         uuid references public.incidents (id) on delete set null,
  created_at          timestamptz not null default now(),
  unique (subject_type, subject_key, metric, day),
  check (counted = (not_counted_reason is null)),
  check ((subject_type = 'device') = (endpoint_id is not null))
);
create index if not exists network_anomalies_day_idx on public.network_anomalies (day desc, anomaly_level);
create index if not exists network_anomalies_flagged_idx on public.network_anomalies (day desc) where counted;

-- Rolls up one UTC day of network_events into network_daily_metrics for every
-- device and person seen that day, and records destinations. Re-running a
-- day replaces its rows (idempotent). Returns the number of metric rows.
create or replace function public.network_rollup_day(p_day date)
returns int
language plpgsql
security definer
set search_path = public
as $$
declare
  n int;
begin
  if p_day is null or p_day >= (now() at time zone 'utc')::date then
    raise exception 'only a completed UTC day can be rolled up';
  end if;

  create temporary table if not exists pg_temp.network_rollup_events on commit drop as
    select null::text as subject_type, null::text as subject_key, null::uuid as subject_endpoint_id, e.*
    from public.network_events e where false;
  truncate pg_temp.network_rollup_events;
  insert into pg_temp.network_rollup_events
  select s.subject_type, s.subject_key, s.endpoint_id, e.*
  from public.network_events e
  cross join lateral (
    values ('device', e.endpoint_id::text, e.endpoint_id),
           ('user', public.network_user_subject(e.process_user), null::uuid)
  ) as s(subject_type, subject_key, endpoint_id)
  where e.observed_at >= p_day::timestamp at time zone 'utc'
    and e.observed_at < (p_day + 1)::timestamp at time zone 'utc'
    and s.subject_key is not null;

  -- Destinations: the attributed name when there is one, else the address.
  insert into public.network_destination_history as h (subject_type, subject_key, destination, first_seen_day, last_seen_day)
  select subject_type, subject_key, coalesce(remote_domain, host(remote_ip)), p_day, p_day
  from pg_temp.network_rollup_events
  where event_type <> 'dns_query' and direction = 'outbound' and remote_scope = 'public' and remote_ip is not null
  group by 1, 2, 3
  on conflict (subject_type, subject_key, destination) do update set
    first_seen_day = least(h.first_seen_day, excluded.first_seen_day),
    last_seen_day = greatest(h.last_seen_day, excluded.last_seen_day);

  delete from public.network_daily_metrics where day = p_day;

  with per_subject as (
    select subject_type, subject_key, (array_agg(subject_endpoint_id))[1] as endpoint_id,
      count(*) filter (where event_type = 'connection_observed' and direction = 'outbound' and coalesce(baseline, false) = false) as connections,
      count(distinct coalesce(remote_domain, host(remote_ip))) filter (where event_type <> 'dns_query' and direction = 'outbound' and remote_scope = 'public') as distinct_destinations,
      count(distinct lower(process_name)) filter (where event_type <> 'dns_query' and process_name is not null) as distinct_processes,
      count(*) filter (where event_type = 'connection_closed' and protocol = 'tcp' and direction = 'outbound' and established_seen = false) as failed_connections,
      count(*) filter (where alert) as alerts,
      count(*) filter (where flow_status = 'measured') as measured,
      coalesce(sum(bytes_sent_delta) filter (where flow_status = 'measured' and remote_scope = 'public'), 0) as sent,
      coalesce(sum(bytes_received_delta) filter (where flow_status = 'measured' and remote_scope = 'public'), 0) as received
    from pg_temp.network_rollup_events
    group by 1, 2
  ), fresh as (
    select subject_type, subject_key, count(*) as new_destinations
    from public.network_destination_history
    where first_seen_day = p_day
    group by 1, 2
  )
  insert into public.network_daily_metrics (subject_type, subject_key, endpoint_id, day, metric, value)
  select p.subject_type, p.subject_key, p.endpoint_id, p_day, m.metric, m.value
  from per_subject p
  left join fresh f using (subject_type, subject_key)
  cross join lateral (values
    ('connections', p.connections::double precision),
    ('distinct_destinations', p.distinct_destinations::double precision),
    ('new_destinations', coalesce(f.new_destinations, 0)::double precision),
    ('distinct_processes', p.distinct_processes::double precision),
    ('failed_connections', p.failed_connections::double precision),
    ('alerts', p.alerts::double precision),
    -- volume only when something was measured that day; null otherwise
    ('bytes_sent', case when p.measured > 0 then p.sent::double precision end),
    ('bytes_received', case when p.measured > 0 then p.received::double precision end),
    -- share of public traffic that went OUT, when there was at least 1 MiB
    ('outbound_share', case when p.measured > 0 and p.sent + p.received >= 1048576
                            then p.sent::double precision / (p.sent + p.received) end)
  ) as m(metric, value);
  get diagnostics n = row_count;
  return n;
end;
$$;
revoke all on function public.network_rollup_day(date) from public, anon, authenticated;

-- What made a subject's day unusual: top processes and destinations by bytes
-- sent and by new connections (no URLs, no payloads exist to show).
create or replace function public.network_day_evidence(p_subject_type text, p_subject_key text, p_day date)
returns jsonb
language sql
stable
security definer
set search_path = public
as $$
  with ev as (
    select e.* from public.network_events e
    where e.observed_at >= p_day::timestamp at time zone 'utc'
      and e.observed_at < (p_day + 1)::timestamp at time zone 'utc'
      and e.event_type <> 'dns_query'
      and case p_subject_type when 'device' then e.endpoint_id::text = p_subject_key
                              else public.network_user_subject(e.process_user) = p_subject_key end
  )
  select jsonb_build_object(
    'top_processes', coalesce((select jsonb_agg(x) from (
        select lower(process_name) as process, sum(bytes_sent_delta) filter (where flow_status = 'measured') as bytes_sent,
               count(*) filter (where event_type = 'connection_observed') as connections
        from ev where process_name is not null group by 1
        order by 2 desc nulls last, 3 desc limit 5) x), '[]'::jsonb),
    'top_destinations', coalesce((select jsonb_agg(x) from (
        select coalesce(remote_domain, host(remote_ip)) as destination, bool_or(remote_domain_confidence = 'low') as shared_address,
               sum(bytes_sent_delta) filter (where flow_status = 'measured') as bytes_sent,
               count(*) filter (where event_type = 'connection_observed') as connections
        from ev where direction = 'outbound' and remote_scope = 'public' group by 1
        order by 3 desc nulls last, 4 desc limit 5) x), '[]'::jsonb),
    'devices', (select count(distinct endpoint_id) from ev));
$$;
revoke all on function public.network_day_evidence(text, text, date) from public, anon, authenticated;

-- Baseline inputs for one scored day: for every subject / metric with a
-- value that day, the mean and SAMPLE standard deviation of its most recent
-- p_max_days OBSERVED values before that day (within p_lookback_days). A day
-- with no events is not a zero -- it has no row and is not counted; neither
-- is a day whose value was not measured (null).
create or replace function public.network_baseline_inputs(p_day date, p_max_days int default 30, p_lookback_days int default 90)
returns jsonb
language sql
stable
security definer
set search_path = public
as $$
  with today as (
    select subject_type, subject_key, endpoint_id, metric, value
    from public.network_daily_metrics where day = p_day and value is not null
  ), hist as (
    select t.subject_type, t.subject_key, t.metric, h.value, h.day,
           row_number() over (partition by t.subject_type, t.subject_key, t.metric order by h.day desc) as rn
    from today t
    join public.network_daily_metrics h
      on h.subject_type = t.subject_type and h.subject_key = t.subject_key and h.metric = t.metric
     and h.day < p_day and h.day >= p_day - p_lookback_days and h.value is not null
  ), agg as (
    select subject_type, subject_key, metric, avg(value) as mean, stddev_samp(value) as stddev, count(*) as sample_count,
           min(day) as window_start, max(day) as window_end
    from hist where rn <= p_max_days group by 1, 2, 3
  )
  select coalesce(jsonb_agg(jsonb_build_object(
      'subject_type', t.subject_type, 'subject_key', t.subject_key, 'endpoint_id', t.endpoint_id, 'metric', t.metric,
      'observed', t.value, 'mean', a.mean, 'stddev', a.stddev, 'sample_count', coalesce(a.sample_count, 0),
      'window_start', a.window_start, 'window_end', a.window_end)
    order by t.subject_type, t.subject_key, t.metric), '[]'::jsonb)
  from today t left join agg a using (subject_type, subject_key, metric);
$$;
revoke all on function public.network_baseline_inputs(date, int, int) from public, anon, authenticated;

-- Stores one scored day: baselines are replaced, anomalies are inserted once
-- (the first classification wins, like ueba_anomaly_results). Returns every
-- anomaly row of that day with its id.
create or replace function public.network_save_results(p_day date, p_baselines jsonb, p_anomalies jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.network_baselines as b (subject_type, subject_key, metric, as_of_day, status, mean, stddev, sample_count, window_start, window_end)
  select x.subject_type, x.subject_key, x.metric, p_day, x.status, x.mean, x.stddev, x.sample_count, x.window_start, x.window_end
  from jsonb_to_recordset(coalesce(p_baselines, '[]'::jsonb)) as x(subject_type text, subject_key text, metric text, status text,
       mean double precision, stddev double precision, sample_count int, window_start date, window_end date)
  on conflict (subject_type, subject_key, metric, as_of_day) do update set
    status = excluded.status, mean = excluded.mean, stddev = excluded.stddev, sample_count = excluded.sample_count,
    window_start = excluded.window_start, window_end = excluded.window_end, computed_at = now();

  insert into public.network_anomalies (subject_type, subject_key, endpoint_id, day, metric, observed_value, baseline_mean, baseline_stddev,
    sample_count, z_score, primary_score, method, anomaly_level, direction, counted, not_counted_reason, explanation, evidence)
  select x.subject_type, x.subject_key, x.endpoint_id, p_day, x.metric, x.observed_value, x.baseline_mean, x.baseline_stddev, x.sample_count,
         x.z_score, x.primary_score, x.method, x.anomaly_level, x.direction, x.counted, x.not_counted_reason, x.explanation, coalesce(x.evidence, '{}')
  from jsonb_to_recordset(coalesce(p_anomalies, '[]'::jsonb)) as x(subject_type text, subject_key text, endpoint_id uuid, metric text,
       observed_value double precision, baseline_mean double precision, baseline_stddev double precision, sample_count int, z_score double precision,
       primary_score double precision, method text, anomaly_level text, direction text, counted boolean, not_counted_reason text,
       explanation text, evidence jsonb)
  on conflict (subject_type, subject_key, metric, day) do nothing;

  return coalesce((select jsonb_agg(jsonb_build_object('id', a.id, 'subject_type', a.subject_type, 'subject_key', a.subject_key,
      'metric', a.metric, 'anomaly_level', a.anomaly_level, 'counted', a.counted, 'incident_id', a.incident_id,
      'ueba_forwarded_at', a.ueba_forwarded_at) order by a.subject_type, a.subject_key, a.metric)
    from public.network_anomalies a where a.day = p_day), '[]'::jsonb);
end;
$$;
revoke all on function public.network_save_results(date, jsonb, jsonb) from public, anon, authenticated;

create or replace function public.network_mark_forwarded(p_anomaly_id uuid, p_activity_type text)
returns boolean
language sql
security definer
set search_path = public
as $$
  update public.network_anomalies set ueba_forwarded_at = coalesce(ueba_forwarded_at, now()), ueba_activity_type = p_activity_type
  where id = p_anomaly_id returning true;
$$;
revoke all on function public.network_mark_forwarded(uuid, text) from public, anon, authenticated;

-- One incident per device, metric and day for a counted ANOMALOUS device
-- anomaly (idempotent: the anomaly remembers its incident).
create or replace function public.network_raise_anomaly_incident(p_anomaly_id uuid)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  a public.network_anomalies;
  v_incident uuid;
  v_summary text;
begin
  select * into a from public.network_anomalies where id = p_anomaly_id for update;
  if not found or a.subject_type <> 'device' or a.anomaly_level <> 'ANOMALOUS' or not a.counted then
    return null;
  end if;
  if a.incident_id is not null then
    return a.incident_id;
  end if;
  v_summary := format('Network behaviour anomaly: %s on %s -- %s (behavioural indicator, not proof of compromise).',
    a.metric, a.day, left(a.explanation, 300));
  insert into public.incidents (endpoint_id, policy_id, source, summary, file_path, action_taken, created_at)
  values (a.endpoint_id, null, 'network', v_summary, null, 'logged', now())
  returning id into v_incident;
  insert into public.alerts (incident_id, type, message, severity, created_at)
  values (v_incident, 'incident_created', 'New incident: ' || v_summary, 'warning', now());
  update public.network_anomalies set incident_id = v_incident where id = a.id;
  return v_incident;
end;
$$;
revoke all on function public.network_raise_anomaly_incident(uuid) from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- Retention: raw events as before; the daily aggregates, baselines and
-- anomalies are kept at least 120 days (a baseline needs history).
-- ---------------------------------------------------------------------
create or replace function public.prune_network_data(p_days int)
returns int
language plpgsql
security definer
set search_path = public
as $$
declare
  n int;
  v_keep int := greatest(p_days, 120);
begin
  if p_days is null or p_days < 1 or p_days > 365 then
    raise exception 'retention days must be 1-365';
  end if;
  delete from public.network_events where observed_at < now() - make_interval(days => p_days);
  get diagnostics n = row_count;
  delete from public.network_connections where status = 'closed' and last_seen_at < now() - make_interval(days => p_days);
  delete from public.network_daily_metrics where day < (now() at time zone 'utc')::date - v_keep;
  delete from public.network_baselines where as_of_day < (now() at time zone 'utc')::date - v_keep;
  delete from public.network_anomalies where day < (now() at time zone 'utc')::date - v_keep;
  delete from public.network_destination_history where last_seen_day < (now() at time zone 'utc')::date - v_keep;
  return n;
end;
$$;
revoke all on function public.prune_network_data(int) from public, anon, authenticated;

-- ---------------------------------------------------------------------
-- RLS / grants: the UEBA rule (0047 ueba_anomaly_results). These tables
-- describe people's behaviour, so only admin, auditor and super_admin read
-- them (admin / super_admin with MFA); read_only does not. Writes go through
-- the server role only.
-- ---------------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array['network_destination_history', 'network_daily_metrics', 'network_baselines', 'network_anomalies'] loop
    execute format('alter table public.%I enable row level security', t);
    execute format('drop policy if exists "authenticated users can read %s" on public.%I', t, t);
    execute format('drop policy if exists "admin/auditor/super_admin can read %s" on public.%I', t, t);
    execute format('create policy "admin/auditor/super_admin can read %s" on public.%I for select to authenticated'
      || ' using (public.current_user_role() in (''admin'', ''auditor'', ''super_admin'') and public.session_meets_role_requirements())', t, t);
    execute format('revoke all privileges on table public.%I from anon', t);
    execute format('revoke all privileges on table public.%I from public', t);
  end loop;
end;
$$;
