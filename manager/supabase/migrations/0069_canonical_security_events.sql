-- Endpoint DLP - Central Security Event Processing Engine, Phase 1:
-- the canonical security event store.
--
-- Design notes (full detail: docs/CENTRAL_SECURITY_EVENT_SCHEMA.md):
--   * ADDITIVE ONLY. No existing table, trigger, function or policy is
--     changed. Every source table (file_events, usb_device_events, ...) keeps
--     its rows and its incidentize triggers exactly as before; those rows stay
--     the forensic evidence. A canonical event is a privacy-minimised,
--     source-neutral PROJECTION of one source row, written by the manager
--     (lib/central), never by an agent.
--   * One canonical row per source row: unique (source_table, source_row_id).
--     source_row_id is the source table's own primary key because several
--     sources have no (or a nullable) agent event_id. Re-ingesting the same
--     source row is a no-op, so retries and overlapping reads are safe.
--     event_id is derived deterministically from that pair by the manager
--     (UUIDv5), so re-normalising always yields the same id.
--   * Privacy: no file path/name, URL, masked value, document name, window
--     title, e-mail subject, or raw serial/address is stored. Files are
--     identified by a SHA-256 content hash (when the agent computed one) and
--     a hash of the normalised path ("fp1-..."); a CHECK rejects the obvious
--     sensitive metadata keys even if application code regresses.
--   * Attribution is explicit and consistent (CHECKs below):
--       confirmed   - the OS identified the account (session/process token)
--       inferred    - console user at event time, event-reported name, ...
--       device_level- the source carries no user concept
--       unresolved  - the source could have named a user and did not (or it
--                     was a service account)
--     A confirmed/inferred row always has a user_id; the other two never do.
--   * Time: event_timestamp is the source's own clock (or the manager's
--     receipt time when the source clock was unusable, flagged in
--     quality_flags). ingestion_timestamp is when the source table recorded
--     the row (NULL when the source does not record one: phishing_url_events).
--     normalized_at is when this canonical row was written.
--   * severity / correlation_id exist so the schema is stable, but are
--     filled by later phases (unified severity: Phase 4, correlation:
--     Phase 5). Phase 1 leaves them NULL; it never invents them.
--   * No tenant_id: the architecture has no tenant concept (single
--     organisation per deployment). Documented, not faked.
--   * canonical_event_rejections is the "no silent event loss" ledger:
--     a source row that cannot be normalised or fails validation is recorded
--     here (reason only, never the payload) and counted, not dropped.
--   * RLS: admin / auditor / super_admin read (MFA aal2 enforced for admin
--     and super_admin by session_meets_role_requirements); read_only reads
--     nothing, like ueba_events: these rows carry user attribution. Nobody
--     but the service role writes.
--
-- Rollback (additive migration, nothing depends on it yet):
--   drop function if exists public.canonical_events_prune(timestamptz, integer);
--   drop function if exists public.canonical_record_rejections(jsonb);
--   drop function if exists public.canonical_ingest_batch(jsonb);
--   drop table if exists public.canonical_event_rejections;
--   drop table if exists public.canonical_security_events;

-- ---------------------------------------------------------------------
-- canonical_security_events
-- ---------------------------------------------------------------------
create table if not exists public.canonical_security_events (
  event_id               uuid primary key,
  schema_version         smallint not null default 1 check (schema_version >= 1),
  normalizer_version     smallint not null default 1 check (normalizer_version >= 1),

  -- Where it came from.
  source_module          text not null check (source_module in (
                           'file_activity', 'file_classification', 'pii_discovery', 'clipboard', 'screen_text',
                           'print', 'usb', 'bluetooth', 'browser_upload', 'phishing_url', 'phishing_email',
                           'screenshot', 'network', 'user_activity')),
  source_table           text not null check (source_table in (
                           'file_events', 'file_classifications', 'pii_scan_events', 'clipboard_events',
                           'screen_text_events', 'print_events', 'usb_device_events', 'bluetooth_device_events',
                           'browser_upload_events', 'phishing_url_events', 'screenshot_events', 'network_events',
                           'user_activity_events')),
  source_row_id          uuid not null,
  source_event_id        uuid,

  event_type             text not null check (char_length(event_type) <= 64 and event_type ~ '^[a-z0-9_]+(\.[a-z0-9_]+)+$'),

  -- When.
  event_timestamp        timestamptz not null check (event_timestamp >= timestamptz '2000-01-01 00:00:00+00'),
  ingestion_timestamp    timestamptz check (ingestion_timestamp is null or ingestion_timestamp >= timestamptz '2000-01-01 00:00:00+00'),
  normalized_at          timestamptz not null default now(),

  -- Which device. (endpoint_id is the platform's device identity.)
  endpoint_id            uuid not null references public.endpoints (id) on delete cascade,

  -- Which user, and how sure we are.
  user_id                text check (user_id is null or char_length(user_id) between 1 and 256),
  user_sid               text check (user_sid is null or user_sid ~ '^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$'),
  windows_session_id     integer check (windows_session_id is null or windows_session_id between 0 and 65535),
  user_attribution       text not null check (user_attribution in ('confirmed', 'inferred', 'device_level', 'unresolved')),
  attribution_basis      text not null check (attribution_basis in (
                           'session_token', 'process_token', 'session_query',
                           'console_session', 'console_user_at_event_time', 'event_user_name',
                           'none', 'not_reported', 'service_account', 'invalid_identity')),
  attribution_confidence text not null check (attribution_confidence in ('high', 'medium', 'low', 'none')),

  -- Process, when the source knows it (base name only, never a path).
  process_id             integer check (process_id is null or process_id >= 0),
  process_name           text check (process_name is null or (char_length(process_name) between 1 and 260 and process_name !~ '[\\/]')),

  -- File identity (no path, no name).
  file_content_hash      text check (file_content_hash is null or file_content_hash ~ '^[0-9a-f]{64}$'),
  file_path_hash         text check (file_path_hash is null or file_path_hash ~ '^fp1-[0-9a-f]{32}$'),
  file_extension         text check (file_extension is null or file_extension ~ '^[a-z0-9_+-]{1,32}$'),
  file_location_type     text check (file_location_type is null or file_location_type ~ '^[a-z0-9_]{1,32}$'),

  -- Network identity.
  source_address         inet,
  source_port            integer check (source_port is null or source_port between 0 and 65535),
  destination_address    inet,
  destination_port       integer check (destination_port is null or destination_port between 0 and 65535),
  destination_host       text check (destination_host is null or (char_length(destination_host) between 1 and 253 and destination_host = lower(destination_host))),

  -- What the source itself reported (never recomputed here).
  classification         text check (classification is null or classification in ('public', 'internal', 'confidential', 'restricted')),
  source_risk_score      integer check (source_risk_score is null or source_risk_score between 0 and 100),
  source_risk_band       text check (source_risk_band is null or source_risk_band in ('low', 'medium', 'high', 'critical')),
  source_decision        text check (source_decision is null or source_decision ~ '^[a-z0-9_]{1,32}$'),
  risk_indicators        text[] not null default '{}' check (
                           cardinality(risk_indicators) <= 16
                           and array_to_string(risk_indicators, ',') ~ '^[a-z0-9_:.,-]*$'
                           and char_length(array_to_string(risk_indicators, ',')) <= 1024),

  -- Filled by later phases (NULL in Phase 1).
  severity               text check (severity is null or severity in ('informational', 'low', 'medium', 'high', 'critical')),
  severity_basis         text check (severity_basis is null or char_length(severity_basis) <= 64),
  correlation_id         uuid,

  quality_flags          text[] not null default '{}' check (
                           cardinality(quality_flags) <= 16
                           and array_to_string(quality_flags, ',') ~ '^[a-z0-9_,]*$'),
  metadata               jsonb not null default '{}'::jsonb check (
                           jsonb_typeof(metadata) = 'object'
                           and octet_length(metadata::text) <= 4096
                           -- defence in depth: the normalizers never emit these;
                           -- the table refuses them even if one regresses.
                           and not (metadata ?| array[
                             'file_path', 'file_name', 'old_path', 'source_path', 'selected_file_path', 'selected_file_name',
                             'url', 'masked_value', 'document_name', 'email_subject', 'subject', 'window_title', 'title',
                             'password', 'secret', 'token', 'serial', 'serial_number', 'address', 'content', 'text'])),

  -- Identity is all-or-nothing and consistent with the attribution claimed.
  constraint canonical_events_attribution_consistent check (
    (user_attribution in ('confirmed', 'inferred') and user_id is not null)
    or (user_attribution in ('device_level', 'unresolved') and user_id is null and user_sid is null)
  ),
  constraint canonical_events_attribution_basis check (
    (user_attribution = 'confirmed' and attribution_basis in ('session_token', 'process_token', 'session_query'))
    or (user_attribution = 'inferred' and attribution_basis in ('console_session', 'console_user_at_event_time', 'event_user_name'))
    or (user_attribution = 'device_level' and attribution_basis = 'none')
    or (user_attribution = 'unresolved' and attribution_basis in ('not_reported', 'service_account', 'invalid_identity'))
  ),
  constraint canonical_events_attribution_confidence check (
    (user_attribution in ('device_level', 'unresolved')) = (attribution_confidence = 'none')
    and (user_attribution <> 'confirmed' or attribution_confidence in ('high', 'medium'))
  ),
  -- A SID only ever accompanies a resolved person.
  constraint canonical_events_sid_needs_user check (user_sid is null or user_id is not null),
  constraint canonical_events_table_module check (
    (source_table = 'file_events' and source_module = 'file_activity')
    or (source_table = 'file_classifications' and source_module = 'file_classification')
    or (source_table = 'pii_scan_events' and source_module = 'pii_discovery')
    or (source_table = 'clipboard_events' and source_module = 'clipboard')
    or (source_table = 'screen_text_events' and source_module = 'screen_text')
    or (source_table = 'print_events' and source_module = 'print')
    or (source_table = 'usb_device_events' and source_module = 'usb')
    or (source_table = 'bluetooth_device_events' and source_module = 'bluetooth')
    or (source_table = 'browser_upload_events' and source_module = 'browser_upload')
    or (source_table = 'phishing_url_events' and source_module in ('phishing_url', 'phishing_email'))
    or (source_table = 'screenshot_events' and source_module = 'screenshot')
    or (source_table = 'network_events' and source_module = 'network')
    or (source_table = 'user_activity_events' and source_module = 'user_activity')
  ),
  constraint canonical_events_source_ref_unique unique (source_table, source_row_id)
);

-- Bounded-window access paths the correlation engine (Phase 5) will use:
-- by device, by user, by file identity, by destination, and a plain time
-- index for the timeline and retention.
create index if not exists canonical_events_time_idx
  on public.canonical_security_events (event_timestamp desc);
create index if not exists canonical_events_endpoint_time_idx
  on public.canonical_security_events (endpoint_id, event_timestamp desc);
create index if not exists canonical_events_user_time_idx
  on public.canonical_security_events (user_id, event_timestamp desc) where user_id is not null;
create index if not exists canonical_events_content_hash_idx
  on public.canonical_security_events (file_content_hash, event_timestamp desc) where file_content_hash is not null;
create index if not exists canonical_events_path_hash_idx
  on public.canonical_security_events (file_path_hash, event_timestamp desc) where file_path_hash is not null;
create index if not exists canonical_events_destination_idx
  on public.canonical_security_events (destination_host, event_timestamp desc) where destination_host is not null;
create index if not exists canonical_events_module_time_idx
  on public.canonical_security_events (source_module, event_timestamp desc);

alter table public.canonical_security_events enable row level security;

drop policy if exists "admin/auditor/super_admin can read canonical_security_events" on public.canonical_security_events;
create policy "admin/auditor/super_admin can read canonical_security_events"
  on public.canonical_security_events
  for select
  to authenticated
  using (
    public.current_user_role() in ('admin', 'auditor', 'super_admin')
    and public.session_meets_role_requirements()
  );

revoke all privileges on table public.canonical_security_events from anon;
revoke all privileges on table public.canonical_security_events from public;
revoke insert, update, delete, truncate, references, trigger on table public.canonical_security_events from authenticated;

-- ---------------------------------------------------------------------
-- canonical_event_rejections: source rows that could not become canonical
-- events. Reason only (a short token), never the row.
-- ---------------------------------------------------------------------
create table if not exists public.canonical_event_rejections (
  source_table       text not null check (source_table in (
                       'file_events', 'file_classifications', 'pii_scan_events', 'clipboard_events',
                       'screen_text_events', 'print_events', 'usb_device_events', 'bluetooth_device_events',
                       'browser_upload_events', 'phishing_url_events', 'screenshot_events', 'network_events',
                       'user_activity_events')),
  source_row_id      uuid not null,
  reason             text not null check (char_length(reason) between 1 and 120 and reason ~ '^[a-z0-9_:.-]+$'),
  attempts           integer not null default 1 check (attempts >= 1),
  first_rejected_at  timestamptz not null default now(),
  last_rejected_at   timestamptz not null default now(),
  primary key (source_table, source_row_id)
);

create index if not exists canonical_rejections_last_idx
  on public.canonical_event_rejections (last_rejected_at desc);

alter table public.canonical_event_rejections enable row level security;

drop policy if exists "admin/auditor/super_admin can read canonical_event_rejections" on public.canonical_event_rejections;
create policy "admin/auditor/super_admin can read canonical_event_rejections"
  on public.canonical_event_rejections
  for select
  to authenticated
  using (
    public.current_user_role() in ('admin', 'auditor', 'super_admin')
    and public.session_meets_role_requirements()
  );

revoke all privileges on table public.canonical_event_rejections from anon;
revoke all privileges on table public.canonical_event_rejections from public;
revoke insert, update, delete, truncate, references, trigger on table public.canonical_event_rejections from authenticated;

-- ---------------------------------------------------------------------
-- canonical_ingest_batch: write one normalised batch. Re-ingesting a
-- source row is a no-op (unique source reference / primary key), so
-- retries are idempotent. Returns counts; a batch is atomic: a malformed
-- row raises (the manager validates first, so this is the backstop) and
-- nothing from the batch is half-written.
-- ---------------------------------------------------------------------
create or replace function public.canonical_ingest_batch(p_events jsonb)
returns jsonb
language plpgsql
security invoker
as $$
declare
  v_received integer;
  v_inserted integer := 0;
begin
  if jsonb_typeof(coalesce(p_events, '[]'::jsonb)) <> 'array' then
    raise exception 'p_events must be a json array' using errcode = '22023';
  end if;
  v_received := jsonb_array_length(coalesce(p_events, '[]'::jsonb));
  if v_received > 1000 then
    raise exception 'batch too large' using errcode = '22023';
  end if;

  with ins as (
    insert into public.canonical_security_events (
      event_id, schema_version, normalizer_version, source_module, source_table, source_row_id, source_event_id,
      event_type, event_timestamp, ingestion_timestamp, endpoint_id,
      user_id, user_sid, windows_session_id, user_attribution, attribution_basis, attribution_confidence,
      process_id, process_name,
      file_content_hash, file_path_hash, file_extension, file_location_type,
      source_address, source_port, destination_address, destination_port, destination_host,
      classification, source_risk_score, source_risk_band, source_decision, risk_indicators,
      severity, severity_basis, correlation_id, quality_flags, metadata
    )
    select
      e.event_id, coalesce(e.schema_version, 1), coalesce(e.normalizer_version, 1), e.source_module, e.source_table,
      e.source_row_id, e.source_event_id,
      e.event_type, e.event_timestamp, e.ingestion_timestamp, e.endpoint_id,
      e.user_id, e.user_sid, e.windows_session_id, e.user_attribution, e.attribution_basis, e.attribution_confidence,
      e.process_id, e.process_name,
      e.file_content_hash, e.file_path_hash, e.file_extension, e.file_location_type,
      e.source_address, e.source_port, e.destination_address, e.destination_port, e.destination_host,
      e.classification, e.source_risk_score, e.source_risk_band, e.source_decision, coalesce(e.risk_indicators, '{}'),
      e.severity, e.severity_basis, e.correlation_id, coalesce(e.quality_flags, '{}'), coalesce(e.metadata, '{}'::jsonb)
    from jsonb_to_recordset(coalesce(p_events, '[]'::jsonb)) as e(
      event_id uuid, schema_version smallint, normalizer_version smallint, source_module text, source_table text,
      source_row_id uuid, source_event_id uuid,
      event_type text, event_timestamp timestamptz, ingestion_timestamp timestamptz, endpoint_id uuid,
      user_id text, user_sid text, windows_session_id integer, user_attribution text, attribution_basis text,
      attribution_confidence text,
      process_id integer, process_name text,
      file_content_hash text, file_path_hash text, file_extension text, file_location_type text,
      source_address inet, source_port integer, destination_address inet, destination_port integer, destination_host text,
      classification text, source_risk_score integer, source_risk_band text, source_decision text, risk_indicators text[],
      severity text, severity_basis text, correlation_id uuid, quality_flags text[], metadata jsonb
    )
    on conflict do nothing
    returning 1
  )
  select count(*) into v_inserted from ins;

  return jsonb_build_object(
    'received', v_received,
    'inserted', v_inserted,
    'duplicates', v_received - v_inserted
  );
end;
$$;

-- ---------------------------------------------------------------------
-- canonical_record_rejections: upsert the rejection ledger. A source row
-- rejected again increments attempts; once it normalises, the manager
-- clears nothing here (the ledger is history, pruned by age).
-- ---------------------------------------------------------------------
create or replace function public.canonical_record_rejections(p_rejections jsonb)
returns integer
language plpgsql
security invoker
as $$
declare
  v_count integer;
begin
  if jsonb_typeof(coalesce(p_rejections, '[]'::jsonb)) <> 'array' then
    raise exception 'p_rejections must be a json array' using errcode = '22023';
  end if;
  if jsonb_array_length(coalesce(p_rejections, '[]'::jsonb)) > 1000 then
    raise exception 'batch too large' using errcode = '22023';
  end if;

  with up as (
    insert into public.canonical_event_rejections (source_table, source_row_id, reason)
    select distinct on (r.source_table, r.source_row_id) r.source_table, r.source_row_id, r.reason
    from jsonb_to_recordset(coalesce(p_rejections, '[]'::jsonb)) as r(source_table text, source_row_id uuid, reason text)
    on conflict (source_table, source_row_id) do update set
      reason = excluded.reason,
      attempts = public.canonical_event_rejections.attempts + 1,
      last_rejected_at = now()
    returning 1
  )
  select count(*) into v_count from up;
  return v_count;
end;
$$;

-- ---------------------------------------------------------------------
-- canonical_events_prune: retention. Deletes canonical events whose
-- event_timestamp is before p_before (at most p_batch per call) and old
-- rejection records. Refuses a cutoff inside the last day so a bad
-- argument cannot empty the store. NOTE for Phase 5/6: once correlation
-- groups reference canonical events, extend this to keep every event that
-- supports an open or recent incident.
-- ---------------------------------------------------------------------
create or replace function public.canonical_events_prune(p_before timestamptz, p_batch integer default 10000)
returns jsonb
language plpgsql
security invoker
as $$
declare
  v_events integer;
  v_rejections integer;
begin
  if p_before is null or p_before > now() - interval '1 day' then
    raise exception 'p_before must be at least one day in the past' using errcode = '22023';
  end if;
  if p_batch is null or p_batch < 1 or p_batch > 100000 then
    raise exception 'p_batch must be between 1 and 100000' using errcode = '22023';
  end if;

  with doomed as (
    select event_id from public.canonical_security_events
    where event_timestamp < p_before
    order by event_timestamp
    limit p_batch
  ), del as (
    delete from public.canonical_security_events c using doomed d where c.event_id = d.event_id returning 1
  )
  select count(*) into v_events from del;

  with del as (
    delete from public.canonical_event_rejections where last_rejected_at < p_before returning 1
  )
  select count(*) into v_rejections from del;

  return jsonb_build_object('events', v_events, 'rejections', v_rejections);
end;
$$;

revoke all on function public.canonical_ingest_batch(jsonb) from public, anon, authenticated;
revoke all on function public.canonical_record_rejections(jsonb) from public, anon, authenticated;
revoke all on function public.canonical_events_prune(timestamptz, integer) from public, anon, authenticated;
grant execute on function public.canonical_ingest_batch(jsonb) to service_role;
grant execute on function public.canonical_record_rejections(jsonb) to service_role;
grant execute on function public.canonical_events_prune(timestamptz, integer) to service_role;
