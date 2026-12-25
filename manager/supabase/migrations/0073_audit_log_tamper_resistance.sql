-- 0073: tamper-resistant audit log.
--
-- audit_logs (0018) was protected only by RLS: browsers cannot write it, but
-- the service role, or anyone holding the database password, could rewrite
-- or delete rows without a trace. This migration adds two layers:
--
--   1. Append-only. A row trigger rejects every UPDATE and DELETE, and the
--      API roles lose UPDATE, DELETE and TRUNCATE. One exception: the
--      actor_id foreign key (on delete set null) may still clear actor_id
--      when a profile is deleted; actor_email keeps the identity. And a row
--      without chain fields may have them filled once (the backfill below).
--
--   2. Tamper-evident. Each new row gets seq (1, 2, 3, ...), prev_hash (the
--      previous row's row_hash) and row_hash = sha256(prev_hash || row). An
--      insert takes a transaction advisory lock, so the chain is linear even
--      with concurrent writers. A row edited or deleted by someone who
--      bypassed the trigger (a superuser disabling it, a restore of edited
--      data) breaks the chain, and public.verify_audit_log_chain() reports
--      the first broken row. The hash leaves out actor_id, the one column
--      the database itself may change.
--
-- Limits. A rejected attempt is rolled back with its own transaction, so it
-- cannot be written to this table; the database log records the error. A
-- wipe of the whole table by its owner leaves an empty, valid chain:
-- compare the row count with an exported copy or a backup.
--
-- Idempotent: re-running keeps existing hashes (backfill only fills rows
-- without one).

alter table public.audit_logs add column if not exists seq bigint;
alter table public.audit_logs add column if not exists prev_hash text;
alter table public.audit_logs add column if not exists row_hash text;

-- The text that is hashed. Fixed field order (jsonb sorts keys) and a UTC
-- timestamp format that does not depend on the session's DateStyle or
-- TimeZone.
create or replace function public.audit_log_row_digest(r public.audit_logs, prev text)
returns text language sql immutable as $$
  select encode(sha256(convert_to(coalesce(prev, '') || '|' || jsonb_build_object(
    'seq', r.seq,
    'id', r.id,
    'actor_email', r.actor_email,
    'action', r.action,
    'target_type', r.target_type,
    'target_id', r.target_id,
    'old_value', r.old_value,
    'new_value', r.new_value,
    'ip_address', r.ip_address,
    'created_at', to_char(r.created_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
  )::text, 'UTF8')), 'hex')
$$;

-- Backfill: rows written before this migration join the chain in the
-- order they were written.
do $$
declare
  r public.audit_logs;
  last_seq bigint;
  last_hash text;
begin
  select seq, row_hash into last_seq, last_hash
    from public.audit_logs where row_hash is not null order by seq desc limit 1;
  last_seq := coalesce(last_seq, 0);
  for r in select * from public.audit_logs where row_hash is null order by created_at, id loop
    last_seq := last_seq + 1;
    r.seq := last_seq;
    update public.audit_logs
       set seq = last_seq, prev_hash = last_hash, row_hash = public.audit_log_row_digest(r, last_hash)
     where id = r.id;
    last_hash := public.audit_log_row_digest(r, last_hash);
  end loop;
end $$;

create unique index if not exists audit_logs_seq_key on public.audit_logs (seq);

-- Chain fields are always set here; values sent by a client are ignored.
create or replace function public.audit_logs_chain() returns trigger
language plpgsql as $$
declare
  last_seq bigint;
  last_hash text;
begin
  perform pg_advisory_xact_lock(hashtext('public.audit_logs chain'));
  select seq, row_hash into last_seq, last_hash
    from public.audit_logs order by seq desc nulls last limit 1;
  new.seq := coalesce(last_seq, 0) + 1;
  new.prev_hash := last_hash;
  new.row_hash := public.audit_log_row_digest(new, last_hash);
  return new;
end $$;

drop trigger if exists audit_logs_chain on public.audit_logs;
create trigger audit_logs_chain before insert on public.audit_logs
  for each row execute function public.audit_logs_chain();

create or replace function public.audit_logs_append_only() returns trigger
language plpgsql as $$
begin
  -- on delete set null from profiles: only actor_id may change, only to null.
  if tg_op = 'UPDATE' and new.actor_id is null
     and (to_jsonb(new) - 'actor_id') = (to_jsonb(old) - 'actor_id') then
    return new;
  end if;
  -- this migration's backfill: chain fields may be filled once on a row
  -- that never had them; nothing else may change.
  if tg_op = 'UPDATE' and old.row_hash is null
     and (to_jsonb(new) - array['seq', 'prev_hash', 'row_hash']) = (to_jsonb(old) - array['seq', 'prev_hash', 'row_hash']) then
    return new;
  end if;
  raise exception 'audit_logs is append-only: % of audit log row % rejected', lower(tg_op), old.id
    using errcode = '42501';
end $$;

drop trigger if exists audit_logs_append_only on public.audit_logs;
create trigger audit_logs_append_only before update or delete on public.audit_logs
  for each row execute function public.audit_logs_append_only();

-- Grants: nobody outside the owner may change or empty the table.
revoke update, delete, truncate on table public.audit_logs from anon, authenticated, service_role, public;

-- Walks the chain in seq order. ok is false at the first row whose hash or
-- link does not match; checked counts the rows read up to that point.
create or replace function public.verify_audit_log_chain()
returns table (ok boolean, checked bigint, total bigint, first_bad_seq bigint, first_bad_id uuid, reason text)
language plpgsql stable as $$
declare
  r public.audit_logs;
  expected_prev text := null;
  n bigint := 0;
  all_rows bigint;
begin
  select count(*) into all_rows from public.audit_logs;
  for r in select * from public.audit_logs order by seq nulls first loop
    n := n + 1;
    if r.seq is null or r.row_hash is null then
      return query select false, n, all_rows, r.seq, r.id, 'row has no chain fields';
      return;
    end if;
    if r.prev_hash is distinct from expected_prev then
      return query select false, n, all_rows, r.seq, r.id, 'link to the previous row is broken (a row was removed or reordered)';
      return;
    end if;
    if r.row_hash <> public.audit_log_row_digest(r, r.prev_hash) then
      return query select false, n, all_rows, r.seq, r.id, 'row content does not match its hash (the row was changed)';
      return;
    end if;
    expected_prev := r.row_hash;
  end loop;
  return query select true, n, all_rows, null::bigint, null::uuid, null::text;
end $$;

revoke all on function public.verify_audit_log_chain() from public, anon, authenticated;
grant execute on function public.verify_audit_log_chain() to service_role;
revoke all on function public.audit_logs_chain() from public, anon, authenticated;
revoke all on function public.audit_logs_append_only() from public, anon, authenticated;
