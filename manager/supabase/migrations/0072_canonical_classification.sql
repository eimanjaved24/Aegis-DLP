-- Central Security Event Processing Engine, Phase 4: shared classification and
-- severity. Additive. The rules run in the manager (lib/central/classification.js,
-- pure and unit-tested); the database stores the result and the reasons.
-- Also fills the two columns reserved in 0069: canonical_security_events.severity
-- and severity_basis.
--
-- Rollback:
--   set CENTRAL_CLASSIFICATION_ENABLED=false, then
--   update public.canonical_security_events set severity = null, severity_basis = null;
--   drop function if exists public.canonical_classification_reset(integer);
--   drop function if exists public.canonical_classification_store(jsonb);
--   drop function if exists public.canonical_classify_pending(integer, boolean);
--   drop table if exists public.canonical_event_classifications;

create table if not exists public.canonical_event_classifications (
  event_id         uuid primary key references public.canonical_security_events (event_id) on delete cascade,
  rules_version    integer not null check (rules_version >= 1),
  security_category text not null check (security_category in (
                     'data_exfiltration', 'sensitive_data_exposure', 'phishing', 'network_threat',
                     'device_control', 'endpoint_activity', 'unclassified')),
  threat_type      text not null check (threat_type ~ '^[a-z0-9_]{1,48}$'),
  data_sensitivity text not null check (data_sensitivity in (
                     'public', 'internal', 'confidential', 'restricted', 'sensitive_unrated', 'none_reported')),
  policy_violation text not null check (policy_violation in ('none', 'would_block', 'alert', 'blocked', 'control_failed')),
  confidence       text not null check (confidence in ('high', 'medium', 'low')),
  evidence_quality text not null check (evidence_quality in ('strong', 'moderate', 'limited')),
  severity         text not null check (severity in ('informational', 'low', 'medium', 'high', 'critical')),
  risk_contribution integer not null check (risk_contribution between 0 and 100),
  explanation      jsonb not null check (jsonb_typeof(explanation) = 'array' and octet_length(explanation::text) <= 4096),
  classified_at    timestamptz not null default now()
);

create index if not exists canonical_classifications_severity_idx
  on public.canonical_event_classifications (severity, classified_at desc);

alter table public.canonical_event_classifications enable row level security;
revoke all privileges on table public.canonical_event_classifications from anon, public, authenticated;
grant select on table public.canonical_event_classifications to authenticated;
drop policy if exists "privileged roles can read canonical_event_classifications" on public.canonical_event_classifications;
create policy "privileged roles can read canonical_event_classifications"
  on public.canonical_event_classifications for select to authenticated
  using (public.current_user_role() in ('admin', 'auditor', 'super_admin') and public.session_meets_role_requirements());

-- Events without a classification, with what the rules need. Rows are
-- oldest first. p_require_enrichment waits for the Phase 3 snapshot so the
-- device criticality is known before the severity is decided.
create or replace function public.canonical_classify_pending(
  p_limit integer default 500, p_require_enrichment boolean default false)
returns jsonb language sql security invoker as $$
  select coalesce(jsonb_agg(to_jsonb(t) order by t.normalized_at), '[]'::jsonb)
    from (
      select c.event_id, c.source_module, c.event_type, c.classification, c.source_risk_score, c.source_risk_band,
             c.source_decision, c.risk_indicators, c.user_attribution, c.attribution_confidence, c.quality_flags,
             c.normalized_at, en.snapshot -> 'asset' ->> 'criticality' as device_criticality
        from public.canonical_security_events c
        left join public.canonical_event_enrichments en on en.event_id = c.event_id
       where not exists (select 1 from public.canonical_event_classifications k where k.event_id = c.event_id)
         and (not p_require_enrichment or en.event_id is not null)
       order by c.normalized_at
       limit least(greatest(coalesce(p_limit, 500), 1), 1000)
    ) t
$$;

-- Stores results, and copies severity onto the event itself. Idempotent.
create or replace function public.canonical_classification_store(p_rows jsonb)
returns integer language plpgsql security invoker as $$
declare v_count integer;
begin
  if jsonb_typeof(p_rows) is distinct from 'array' or jsonb_array_length(p_rows) > 1000 then
    raise exception 'p_rows must be an array of at most 1000 rows' using errcode = '22023';
  end if;
  insert into public.canonical_event_classifications
    (event_id, rules_version, security_category, threat_type, data_sensitivity, policy_violation,
     confidence, evidence_quality, severity, risk_contribution, explanation)
  select r.event_id, r.rules_version, r.security_category, r.threat_type, r.data_sensitivity, r.policy_violation,
         r.confidence, r.evidence_quality, r.severity, r.risk_contribution, r.explanation
    from jsonb_to_recordset(p_rows) as r(
      event_id uuid, rules_version integer, security_category text, threat_type text, data_sensitivity text,
      policy_violation text, confidence text, evidence_quality text, severity text, risk_contribution integer,
      explanation jsonb)
  on conflict (event_id) do nothing;
  get diagnostics v_count = row_count;

  update public.canonical_security_events c
     set severity = k.severity, severity_basis = 'rules_v' || k.rules_version
    from public.canonical_event_classifications k
   where k.event_id = c.event_id
     and k.event_id in (select (x ->> 'event_id')::uuid from jsonb_array_elements(p_rows) x)
     and (c.severity is distinct from k.severity or c.severity_basis is distinct from 'rules_v' || k.rules_version);
  return v_count;
end $$;

-- After the rules change: drop results made by older rules so they run again.
create or replace function public.canonical_classification_reset(p_below integer)
returns integer language plpgsql security invoker as $$
declare v_count integer;
begin
  delete from public.canonical_event_classifications where rules_version < p_below;
  get diagnostics v_count = row_count;
  update public.canonical_security_events c set severity = null, severity_basis = null
   where c.severity is not null
     and not exists (select 1 from public.canonical_event_classifications k where k.event_id = c.event_id);
  return v_count;
end $$;

revoke all on function public.canonical_classify_pending(integer, boolean) from public, anon, authenticated;
revoke all on function public.canonical_classification_store(jsonb) from public, anon, authenticated;
revoke all on function public.canonical_classification_reset(integer) from public, anon, authenticated;
grant execute on function public.canonical_classify_pending(integer, boolean) to service_role;
grant execute on function public.canonical_classification_store(jsonb) to service_role;
grant execute on function public.canonical_classification_reset(integer) to service_role;
