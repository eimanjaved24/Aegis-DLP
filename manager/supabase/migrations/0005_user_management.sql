-- Endpoint DLP - Milestone 5: admin authentication (Supabase Auth)
--
-- Design notes:
--   * Closes the gap where anyone with the anon key could read the console
--     with no login at all: the "anon can read endpoints/endpoint_groups"
--     policies from earlier migrations are dropped and replaced with
--     authenticated-only, role-aware ones.
--   * Supabase Auth (auth.users) handles identity only. App-level role
--     lives in `profiles`, populated automatically for every new signup via
--     an `after insert on auth.users` trigger (defaults to 'read_only';
--     upgrades happen via PATCH /api/users/:id/role, super_admin only).
--   * `current_user_role()` is `security definer` so RLS policies (on
--     other tables, and on profiles' own "read own row" policy) can call it
--     without recursing into profiles' RLS.
--   * `session_meets_role_requirements()` layers an MFA requirement on top
--     of role: admin/super_admin must be at aal2 (i.e. completed a TOTP
--     challenge) to read anything, matching the same rule enforced
--     independently by the Express requireRole middleware for writes. This
--     is checked via `auth.jwt() ->> 'aal'`, a claim Supabase's GoTrue sets
--     on every access token once MFA is verified for that session.
--   * login_history is written only by the Express service-role client
--     (POST /api/auth/login-history, right after a successful sign-in) --
--     Supabase's own auth audit log isn't app-queryable, so this is the
--     simplest way to get a queryable login history.

-- ---------------------------------------------------------------------
-- Role enum + profiles
-- ---------------------------------------------------------------------
-- Postgres has no `create type if not exists`, so guard it manually --
-- this whole file is meant to be safe to re-run if a prior attempt only
-- got partway through.
do $$
begin
  if not exists (select 1 from pg_type where typname = 'user_role') then
    create type public.user_role as enum ('super_admin', 'admin', 'auditor', 'read_only');
  end if;
end
$$;

create table if not exists public.profiles (
  id          uuid primary key references auth.users (id) on delete cascade,
  email       text not null,
  role        public.user_role not null default 'read_only',
  created_at  timestamptz not null default now()
);

alter table public.profiles enable row level security;

drop policy if exists "users can read own profile" on public.profiles;

create policy "users can read own profile"
  on public.profiles
  for select
  to authenticated
  using (auth.uid() = id);

-- No insert/update/delete policies for anon/authenticated: profile rows
-- are only ever created by the trigger below and role changes only ever
-- happen via PATCH /api/users/:id/role (service role, super_admin-gated).

-- ---------------------------------------------------------------------
-- Auto-create a profile row for every new auth.users signup.
-- ---------------------------------------------------------------------
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.profiles (id, email, role)
  values (new.id, new.email, 'read_only');
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------------------------------------------------------------------
-- Role/MFA helper functions, reused by every RLS policy below.
-- ---------------------------------------------------------------------
create or replace function public.current_user_role()
returns public.user_role
language sql
security definer
stable
set search_path = public
as $$
  select role from public.profiles where id = auth.uid();
$$;

-- admin/super_admin must be at aal2 (MFA-verified session) to read
-- anything; auditor/read_only have no MFA mandate. Returns false (no
-- access) for a session with no profile row at all.
create or replace function public.session_meets_role_requirements()
returns boolean
language sql
security definer
stable
set search_path = public
as $$
  select case public.current_user_role()
    when 'admin' then (auth.jwt() ->> 'aal') = 'aal2'
    when 'super_admin' then (auth.jwt() ->> 'aal') = 'aal2'
    when 'auditor' then true
    when 'read_only' then true
    else false
  end;
$$;

-- ---------------------------------------------------------------------
-- login_history: written by the Express service role only.
-- ---------------------------------------------------------------------
create table if not exists public.login_history (
  id             uuid primary key default gen_random_uuid(),
  user_id        uuid references auth.users (id) on delete set null,
  email          text not null,
  logged_in_at   timestamptz not null default now(),
  ip_address     text,
  user_agent     text
);

create index if not exists login_history_logged_in_at_idx on public.login_history (logged_in_at desc);

alter table public.login_history enable row level security;

drop policy if exists "admin/auditor/super_admin can read login_history" on public.login_history;

create policy "admin/auditor/super_admin can read login_history"
  on public.login_history
  for select
  to authenticated
  using (
    public.current_user_role() in ('admin', 'auditor', 'super_admin')
    and public.session_meets_role_requirements()
  );

-- No insert/update/delete policies for anon/authenticated: only the
-- service role (Express) writes login_history.

-- ---------------------------------------------------------------------
-- endpoints / endpoint_groups: replace anon read access with
-- authenticated + role/MFA-aware access.
-- ---------------------------------------------------------------------
drop policy if exists "anon can read endpoints" on public.endpoints;
drop policy if exists "authenticated users can read endpoints" on public.endpoints;

create policy "authenticated users can read endpoints"
  on public.endpoints
  for select
  to authenticated
  using (public.session_meets_role_requirements());

drop policy if exists "anon can read endpoint_groups" on public.endpoint_groups;
drop policy if exists "authenticated users can read endpoint_groups" on public.endpoint_groups;

create policy "authenticated users can read endpoint_groups"
  on public.endpoint_groups
  for select
  to authenticated
  using (public.session_meets_role_requirements());

-- endpoint_secrets and enrollment_codes already have zero anon/authenticated
-- policies (service-role only) from earlier migrations -- unaffected here.
-- All writes to endpoints/endpoint_groups/enrollment_codes already only
-- ever happen through the Express service-role client; the new
-- requireAuth/requireRole middleware there is what gates write access
-- (admin/super_admin only), matching these read policies.
