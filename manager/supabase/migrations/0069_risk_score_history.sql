-- History of user, device and session risk scores. A row is added only when the
-- score, level or configuration differs from the previous row for that entity.
create table if not exists public.risk_score_history (
  id               bigint generated always as identity primary key,
  entity_kind      text not null check (entity_kind in ('user','device','session')),
  entity_id        text not null check (char_length(entity_id) between 1 and 200),
  score            integer not null check (score between 0 and 100),
  level            text check (level in ('low','medium','high','critical')),
  formula_version  integer not null,
  config_hash      text not null,
  settings_version integer not null,
  sources          jsonb not null default '[]'::jsonb,
  recorded_at      timestamptz not null
);
create index if not exists risk_score_history_entity_idx on public.risk_score_history (entity_kind, entity_id, id desc);
create index if not exists risk_score_history_time_idx on public.risk_score_history (recorded_at);

create or replace function public.risk_history_record(p_kind text, p_entity text, p_score integer, p_level text,
  p_formula integer, p_config_hash text, p_settings integer, p_sources jsonb, p_now timestamptz) returns boolean
language plpgsql security definer set search_path = '' as $$
declare r public.risk_score_history%rowtype;
begin
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext(p_kind || ':' || p_entity));
  select * into r from public.risk_score_history where entity_kind = p_kind and entity_id = p_entity order by id desc limit 1;
  if found and r.score = p_score and r.level is not distinct from p_level and r.config_hash = p_config_hash then return false; end if;
  insert into public.risk_score_history (entity_kind, entity_id, score, level, formula_version, config_hash, settings_version, sources, recorded_at)
    values (p_kind, p_entity, p_score, p_level, p_formula, p_config_hash, p_settings, p_sources, p_now);
  return true;
end $$;
revoke all on function public.risk_history_record(text, text, integer, text, integer, text, integer, jsonb, timestamptz) from public, anon, authenticated;

alter table public.risk_score_history enable row level security;
drop policy if exists "admin/auditor/super_admin can read risk_score_history" on public.risk_score_history;
create policy "admin/auditor/super_admin can read risk_score_history" on public.risk_score_history for select to authenticated
  using (public.current_user_role() in ('admin','auditor','super_admin') and public.session_meets_role_requirements());
revoke all privileges on table public.risk_score_history from anon, public;
revoke insert, update, delete, truncate on table public.risk_score_history from authenticated;
grant select on table public.risk_score_history to authenticated;
