-- Event risk score records (event risk formula in lib/ueba/risk/eventRisk.js).
-- Additive. Immutable: one row per (source, event, formula+config hash).
create table if not exists public.event_risk_scores (
  id              uuid primary key default gen_random_uuid(),
  source          text not null check (source in ('pii','file','clipboard','print','usb','browser_upload',
                    'phishing','screenshot','bluetooth','network','application','session')),
  source_event_id text not null,
  endpoint_id     uuid not null references public.endpoints (id) on delete cascade,
  occurred_at     timestamptz not null,
  status          text not null check (status in ('scored','insufficient_data')),
  score           integer check (score between 0 and 100),
  level           text check (level in ('low','medium','high','critical')),
  formula_version integer not null,
  config_hash     text not null,
  input_hash      text not null,
  factors         jsonb not null,
  missing         jsonb not null,
  calculated_at   timestamptz not null default now(),
  unique (source, source_event_id, config_hash),
  check ((status = 'scored') = (score is not null and level is not null))
);
create index if not exists event_risk_scores_endpoint_idx on public.event_risk_scores (endpoint_id, occurred_at desc);
create index if not exists event_risk_scores_top_idx on public.event_risk_scores (score desc, occurred_at desc);

create or replace function public.event_risk_scores_immutable() returns trigger
language plpgsql set search_path = '' as $$
begin
  raise exception 'event_risk_scores rows are immutable';
end $$;
drop trigger if exists event_risk_scores_no_update on public.event_risk_scores;
create trigger event_risk_scores_no_update before update on public.event_risk_scores
  for each row execute function public.event_risk_scores_immutable();
revoke all on function public.event_risk_scores_immutable() from public, anon, authenticated;

alter table public.event_risk_scores enable row level security;
drop policy if exists "admin/auditor/super_admin can read event_risk_scores" on public.event_risk_scores;
create policy "admin/auditor/super_admin can read event_risk_scores" on public.event_risk_scores
  for select to authenticated
  using (public.current_user_role() in ('admin','auditor','super_admin') and public.session_meets_role_requirements());
revoke all privileges on table public.event_risk_scores from anon, public;
revoke insert, update, delete, truncate on table public.event_risk_scores from authenticated;
grant select on table public.event_risk_scores to authenticated;
