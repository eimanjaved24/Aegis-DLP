-- Stops a manually resolved escalation from reopening on the next evaluation: the same
-- entity at the same or a lower level stays quiet for 24 hours (a higher level reopens).
-- Replaces risk_escalation_apply from 0066 (the new signature has one extra defaulted argument).
-- Numbered 0068: written as 0065 on feature/ueba-event-risk, but it needs 0066 first.
drop function if exists public.risk_escalation_apply(text, text, text, integer, text, jsonb, timestamptz);
create or replace function public.risk_escalation_apply(p_kind text, p_entity text, p_level text, p_score integer,
  p_config_hash text, p_reason jsonb, p_now timestamptz, p_suppress_seconds integer default 86400) returns text
language plpgsql security definer set search_path = '' as $$
declare r public.risk_entity_escalations%rowtype; last public.risk_entity_escalations%rowtype; rank_new int; rank_old int;
begin
  select * into r from public.risk_entity_escalations where entity_kind = p_kind and entity_id = p_entity and status <> 'resolved' for update;
  if p_level is null then
    if not found then return 'none'; end if;
    update public.risk_entity_escalations set status = 'resolved', resolution = 'recovered', resolved_at = p_now, updated_at = p_now, score = coalesce(p_score, score) where id = r.id;
    insert into public.risk_entity_escalation_events (escalation_id, event_type, from_level, score, at) values (r.id, 'recovered', r.level, p_score, p_now);
    return 'recovered';
  end if;
  if not found then
    -- after a manual resolve, stay quiet for a while unless the level is higher than the one resolved
    select * into last from public.risk_entity_escalations where entity_kind = p_kind and entity_id = p_entity
      and status = 'resolved' and resolution = 'manual' and resolved_at > p_now - make_interval(secs => p_suppress_seconds)
      order by resolved_at desc limit 1;
    if found and (case p_level when 'critical' then 2 else 1 end) <= (case last.level when 'critical' then 2 else 1 end) then
      return 'suppressed';
    end if;
    insert into public.risk_entity_escalations (entity_kind, entity_id, level, peak_level, score, config_hash, reason, opened_at, updated_at)
      values (p_kind, p_entity, p_level, p_level, p_score, p_config_hash, p_reason, p_now, p_now) returning * into r;
    insert into public.risk_entity_escalation_events (escalation_id, event_type, to_level, score, at) values (r.id, 'opened', p_level, p_score, p_now);
    return 'opened';
  end if;
  rank_new := case p_level when 'critical' then 2 else 1 end;
  rank_old := case r.level when 'critical' then 2 else 1 end;
  if rank_new > rank_old then
    -- a higher level re-opens an acknowledged escalation so it is seen again
    update public.risk_entity_escalations set level = p_level, peak_level = p_level, status = 'open', acknowledged_by = null, acknowledged_at = null,
      score = p_score, config_hash = p_config_hash, reason = p_reason, updated_at = p_now where id = r.id;
    insert into public.risk_entity_escalation_events (escalation_id, event_type, from_level, to_level, score, at) values (r.id, 'raised', r.level, p_level, p_score, p_now);
    return 'raised';
  elsif rank_new < rank_old then
    update public.risk_entity_escalations set level = p_level, score = p_score, config_hash = p_config_hash, reason = p_reason, updated_at = p_now where id = r.id;
    insert into public.risk_entity_escalation_events (escalation_id, event_type, from_level, to_level, score, at) values (r.id, 'lowered', r.level, p_level, p_score, p_now);
    return 'lowered';
  end if;
  update public.risk_entity_escalations set score = p_score, updated_at = p_now where id = r.id;
  return 'unchanged';
end $$;
revoke all on function public.risk_escalation_apply(text, text, text, integer, text, jsonb, timestamptz, integer) from public, anon, authenticated;
