-- Versioned risk settings. Append-only: the highest version is active and every
-- older version stays so past scores can be explained. Written by the server only.
create table if not exists public.risk_settings_versions (
  version            integer primary key check (version > 0),
  settings           jsonb not null,
  event_config_hash  text not null,
  user_config_hash   text not null,
  device_config_hash text not null,
  note               text,
  created_by         uuid references auth.users (id) on delete set null,
  created_at         timestamptz not null default now()
);

create or replace function public.risk_settings_versions_immutable() returns trigger
language plpgsql set search_path = '' as $$
begin
  raise exception 'risk_settings_versions rows are immutable';
end $$;
drop trigger if exists risk_settings_versions_no_change on public.risk_settings_versions;
create trigger risk_settings_versions_no_change before update or delete on public.risk_settings_versions
  for each row execute function public.risk_settings_versions_immutable();
revoke all on function public.risk_settings_versions_immutable() from public, anon, authenticated;

alter table public.risk_settings_versions enable row level security;
drop policy if exists "admin/auditor/super_admin can read risk_settings_versions" on public.risk_settings_versions;
create policy "admin/auditor/super_admin can read risk_settings_versions" on public.risk_settings_versions
  for select to authenticated
  using (public.current_user_role() in ('admin','auditor','super_admin') and public.session_meets_role_requirements());
revoke all privileges on table public.risk_settings_versions from anon, public;
revoke insert, update, delete, truncate on table public.risk_settings_versions from authenticated;
grant select on table public.risk_settings_versions to authenticated;
