-- Endpoint DLP - UEBA daily pipeline, Round 3: a lease lock for background jobs.
--
-- Two manager instances (or a restart that overlaps the old process) must not
-- run the same UEBA job at the same time. A lease is a row with an owner and an
-- expiry: whoever holds an unexpired lease runs; a crashed holder's lease simply
-- expires, so no job can stay locked forever. Used by the daily detection job.
--
-- Service role only: the table has RLS enabled and no policy, and the three
-- functions are executable by service_role alone. Numbered after 0050; not
-- applied to any hosted project by this file being added.

create table if not exists public.ueba_job_locks (
  job         text primary key check (char_length(job) between 1 and 64),
  owner       text not null check (char_length(owner) between 1 and 128),
  acquired_at timestamptz not null default now(),
  expires_at  timestamptz not null
);

alter table public.ueba_job_locks enable row level security;
revoke all on public.ueba_job_locks from public, anon, authenticated;

-- true when the caller now holds the lease (new, expired, or already its own).
create or replace function public.ueba_job_lock_acquire(
  p_job text,
  p_owner text,
  p_ttl_seconds integer,
  p_now timestamptz default now()
)
returns boolean
language plpgsql
security invoker
as $$
declare
  v_rows integer;
begin
  if p_job is null or char_length(p_job) not between 1 and 64
     or p_owner is null or char_length(p_owner) not between 1 and 128
     or p_ttl_seconds is null or p_ttl_seconds not between 10 and 86400 then
    raise exception 'invalid lock arguments' using errcode = '22023';
  end if;

  insert into public.ueba_job_locks as l (job, owner, acquired_at, expires_at)
  values (p_job, p_owner, p_now, p_now + make_interval(secs => p_ttl_seconds))
  on conflict (job) do update
    set owner = excluded.owner,
        acquired_at = case when l.owner = excluded.owner then l.acquired_at else excluded.acquired_at end,
        expires_at = excluded.expires_at
    where l.expires_at <= p_now or l.owner = excluded.owner;
  get diagnostics v_rows = row_count;
  return v_rows > 0;
end;
$$;

-- Extends a lease the caller still holds. false: it was lost (expired and taken).
create or replace function public.ueba_job_lock_renew(
  p_job text,
  p_owner text,
  p_ttl_seconds integer,
  p_now timestamptz default now()
)
returns boolean
language plpgsql
security invoker
as $$
declare
  v_rows integer;
begin
  if p_ttl_seconds is null or p_ttl_seconds not between 10 and 86400 then
    raise exception 'invalid lock arguments' using errcode = '22023';
  end if;
  update public.ueba_job_locks
     set expires_at = p_now + make_interval(secs => p_ttl_seconds)
   where job = p_job and owner = p_owner and expires_at > p_now;
  get diagnostics v_rows = row_count;
  return v_rows > 0;
end;
$$;

-- Frees the lease at once, but only for its owner.
create or replace function public.ueba_job_lock_release(p_job text, p_owner text)
returns boolean
language plpgsql
security invoker
as $$
declare
  v_rows integer;
begin
  delete from public.ueba_job_locks where job = p_job and owner = p_owner;
  get diagnostics v_rows = row_count;
  return v_rows > 0;
end;
$$;

revoke all on function public.ueba_job_lock_acquire(text, text, integer, timestamptz) from public, anon, authenticated;
revoke all on function public.ueba_job_lock_renew(text, text, integer, timestamptz) from public, anon, authenticated;
revoke all on function public.ueba_job_lock_release(text, text) from public, anon, authenticated;
grant execute on function public.ueba_job_lock_acquire(text, text, integer, timestamptz) to service_role;
grant execute on function public.ueba_job_lock_renew(text, text, integer, timestamptz) to service_role;
grant execute on function public.ueba_job_lock_release(text, text) to service_role;