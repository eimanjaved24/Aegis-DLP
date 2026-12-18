-- Links event risk scores to a Windows session and records the session config hash.
-- Additive. Rows stored before this migration stay without a session.
alter table public.event_risk_scores
  add column if not exists windows_session_id integer check (windows_session_id between 0 and 65535);
create index if not exists event_risk_scores_session_idx
  on public.event_risk_scores (endpoint_id, windows_session_id, occurred_at desc)
  where windows_session_id is not null;
alter table public.risk_settings_versions add column if not exists session_config_hash text;
