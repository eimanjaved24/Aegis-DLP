-- Who and which activity an event risk score belongs to. Additive; rows from
-- before this migration stay unattributed (the table is immutable).
alter table public.event_risk_scores
  add column if not exists user_id text,
  add column if not exists identity_source text,
  add column if not exists group_key text;
create index if not exists event_risk_scores_user_idx
  on public.event_risk_scores (user_id, occurred_at desc) where user_id is not null;
