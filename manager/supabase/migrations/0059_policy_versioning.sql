-- 0059: policy versioning, rollback and content-based policy hashing.
-- docs/POLICY_VERSIONING.md, docs/POLICY_HASHING.md.
--
-- Additive. What it adds:
--   * public.policy_content(policies) -> jsonb: the canonical BEHAVIOUR content
--     of a policy (everything the agent or the resolver acts on; not name,
--     timestamps or authorship).
--   * public.policy_content_hash(policies) -> sha256 hex of a domain-separated
--     prefix + that jsonb's text. jsonb text is canonical: object keys sorted
--     (shorter first, then bytewise), duplicates removed, fixed ", " / ": "
--     separators. Arrays keep their order (an order change is a change).
--   * policies.version (per-policy, sequential), policies.content_hash,
--     policies.updated_by and policies.change_note (who and why, for the next
--     version row).
--   * public.policy_versions: one immutable FULL snapshot per version
--     (create / update / rollback / delete / baseline). No FK to policies:
--     history outlives a deleted policy. Append-only for every role,
--     service role included (trigger).
--   * Triggers on policies, so a policy write and its version row commit or
--     roll back together. The version number is allocated under the policy's
--     row lock (concurrent UPDATEs serialize on it), with unique
--     (policy_id, version) as a backstop.
--   * public.policy_rollback(policy, version, actor, note): restores a
--     snapshot as a NEW version (service role only; the API checks the role
--     and validates the snapshot first).
--   The audit_logs action list is unchanged: the API records a rollback as
--   'policy.update' with operation 'rollback' in new_value.
--
-- A write that changes neither the behaviour content nor the name creates no
-- version and keeps the hash (e.g. a PATCH that only bumps updated_at).
-- A rename creates a version (the snapshot changed) with the same hash.
--
-- IMPORTANT for later migrations: a new policies column that changes agent
-- behaviour must be added to policy_content() (and to the JS mirror in
-- manager/server/src/lib/policyHash.js) and to policy_rollback().

-- ---------------------------------------------------------------------
-- 1. Columns
-- ---------------------------------------------------------------------
alter table public.policies add column if not exists version integer not null default 1;
alter table public.policies add column if not exists content_hash text;
alter table public.policies add column if not exists updated_by uuid;
alter table public.policies add column if not exists change_note text;

alter table public.policies drop constraint if exists policies_version_positive;
alter table public.policies add constraint policies_version_positive check (version >= 1);
alter table public.policies drop constraint if exists policies_change_note_length;
alter table public.policies add constraint policies_change_note_length
  check (change_note is null or (char_length(change_note) between 1 and 500 and change_note !~ '[\x01-\x08\x0b\x0c\x0e-\x1f]'));

-- ---------------------------------------------------------------------
-- 2. Canonical content and its hash
-- ---------------------------------------------------------------------
create or replace function public.policy_content(p public.policies)
returns jsonb
language sql
stable
set search_path = public
as $$
  select jsonb_build_object(
    'id', p.id,
    'type', p.type,
    'enabled', p.enabled,
    'target_type', p.target_type,
    'target_id', p.target_id,
    'excluded_group_id', p.excluded_group_id,
    'extensions', to_jsonb(p.extensions),
    'discovery_config', p.discovery_config,
    'phishing_config', p.phishing_config,
    'clipboard_config', p.clipboard_config,
    'print_config', p.print_config,
    'usb_config', p.usb_config,
    'bluetooth_config', p.bluetooth_config,
    'browser_upload_config', p.browser_upload_config,
    'network_config', p.network_config,
    'screenshot_config', p.screenshot_config,
    'user_activity_config', p.user_activity_config
  );
$$;

create or replace function public.policy_content_hash(p public.policies)
returns text
language sql
stable
set search_path = public
as $$
  select encode(sha256(convert_to('aegis.policy.content.v1' || chr(10) || public.policy_content(p)::text, 'UTF8')), 'hex');
$$;

-- ---------------------------------------------------------------------
-- 3. Version history
-- ---------------------------------------------------------------------
create table if not exists public.policy_versions (
  id                    uuid primary key default gen_random_uuid(),
  policy_id             uuid not null,
  version               integer not null check (version >= 1),
  operation             text not null check (operation in ('baseline', 'create', 'update', 'rollback', 'delete')),
  snapshot              jsonb not null check (jsonb_typeof(snapshot) = 'object'),
  content_hash          text not null check (content_hash ~ '^[0-9a-f]{64}$'),
  policy_name           text not null,
  policy_type           text not null,
  enabled               boolean not null,
  author_id             uuid,            -- no FK: deleting a profile must not rewrite history
  change_note           text,
  previous_version      integer check (previous_version is null or previous_version >= 1),
  restored_from_version integer check (restored_from_version is null or restored_from_version >= 1),
  created_at            timestamptz not null default now(),
  constraint policy_versions_policy_version_key unique (policy_id, version),
  constraint policy_versions_rollback_source check ((operation = 'rollback') = (restored_from_version is not null))
);

create index if not exists policy_versions_policy_idx on public.policy_versions (policy_id, version desc);
create index if not exists policy_versions_created_idx on public.policy_versions (created_at desc);

-- Append-only, for everyone (the service role bypasses RLS, not triggers).
create or replace function public.policy_versions_immutable()
returns trigger
language plpgsql
as $$
begin
  raise exception 'policy_versions is append-only (% refused)', tg_op using errcode = '42501';
end;
$$;

drop trigger if exists policy_versions_no_update on public.policy_versions;
create trigger policy_versions_no_update
  before update or delete on public.policy_versions
  for each row execute function public.policy_versions_immutable();
drop trigger if exists policy_versions_no_truncate on public.policy_versions;
create trigger policy_versions_no_truncate
  before truncate on public.policy_versions
  for each statement execute function public.policy_versions_immutable();

alter table public.policy_versions enable row level security;
-- Same read rule as public.policies (0006): any signed-in role that meets its
-- role requirements (admins need MFA). A snapshot holds nothing a current
-- policy row does not.
drop policy if exists "authenticated users can read policy versions" on public.policy_versions;
create policy "authenticated users can read policy versions"
  on public.policy_versions
  for select
  to authenticated
  using (public.session_meets_role_requirements());
revoke all on public.policy_versions from public;
revoke insert, update, delete, truncate, references, trigger on public.policy_versions from anon, authenticated;
revoke all on public.policy_versions from anon;
grant select on public.policy_versions to authenticated;

-- ---------------------------------------------------------------------
-- 4. Backfill (before the triggers exist, so it allocates no versions)
-- ---------------------------------------------------------------------
update public.policies p set content_hash = public.policy_content_hash(p)
  where p.content_hash is distinct from public.policy_content_hash(p);

insert into public.policy_versions (policy_id, version, operation, snapshot, content_hash, policy_name, policy_type, enabled,
                                    author_id, change_note, created_at)
select p.id, p.version, 'baseline', to_jsonb(p) - 'change_note', p.content_hash, p.name, p.type, p.enabled,
       coalesce(p.updated_by, p.created_by), 'state when version history began (migration 0059)', now()
  from public.policies p
 where not exists (select 1 from public.policy_versions v where v.policy_id = p.id);

alter table public.policies alter column content_hash set not null;
alter table public.policies drop constraint if exists policies_content_hash_format;
alter table public.policies add constraint policies_content_hash_format check (content_hash ~ '^[0-9a-f]{64}$');

-- ---------------------------------------------------------------------
-- 5. Triggers on policies
-- ---------------------------------------------------------------------
-- BEFORE: the hash is always recomputed (a client can never set it) and the
-- version is allocated here. INSERT is version 1; an UPDATE is a new version
-- only when the behaviour content or the name changed.
create or replace function public.policies_version_before()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  new.content_hash := public.policy_content_hash(new);
  if tg_op = 'INSERT' then
    new.version := 1;
  elsif new.content_hash is distinct from old.content_hash or new.name is distinct from old.name then
    new.version := old.version + 1;
  else
    new.version := old.version;
    new.change_note := old.change_note; -- nothing new to describe
  end if;
  return new;
end;
$$;

-- AFTER: the version row, in the same transaction. The operation is 'create'
-- or 'update' unless policy_rollback() said otherwise for this transaction.
create or replace function public.policies_version_after()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_op text;
  v_restored integer;
begin
  if tg_op = 'DELETE' then
    insert into public.policy_versions (policy_id, version, operation, snapshot, content_hash, policy_name, policy_type, enabled,
                                        author_id, change_note, previous_version)
    values (old.id, old.version + 1, 'delete', to_jsonb(old) - 'change_note', old.content_hash, old.name, old.type, old.enabled,
            old.updated_by, null, old.version);
    return old;
  end if;
  if tg_op = 'UPDATE' and new.version = old.version then
    return new;
  end if;
  v_restored := nullif(current_setting('aegis.policy_restored_from', true), '')::integer;
  v_op := case when tg_op = 'INSERT' then 'create' when v_restored is not null then 'rollback' else 'update' end;
  insert into public.policy_versions (policy_id, version, operation, snapshot, content_hash, policy_name, policy_type, enabled,
                                      author_id, change_note, previous_version, restored_from_version)
  values (new.id, new.version, v_op, to_jsonb(new) - 'change_note', new.content_hash, new.name, new.type, new.enabled,
          case when tg_op = 'INSERT' then coalesce(new.updated_by, new.created_by) else new.updated_by end,
          new.change_note,
          case when tg_op = 'INSERT' then null else old.version end,
          case when v_op = 'rollback' then v_restored else null end);
  return new;
end;
$$;

drop trigger if exists policies_version_before on public.policies;
create trigger policies_version_before
  before insert or update on public.policies
  for each row execute function public.policies_version_before();
drop trigger if exists policies_version_after on public.policies;
create trigger policies_version_after
  after insert or update or delete on public.policies
  for each row execute function public.policies_version_after();

-- ---------------------------------------------------------------------
-- 6. Rollback
-- ---------------------------------------------------------------------
-- Restores version p_version of p_policy_id as a NEW version. Returns the
-- updated policy row as jsonb, or raises:
--   P0002 policy not found (deleted) / version not found
--   22023 restoring would change nothing (the current content and name already equal it)
-- The snapshot is applied to every behaviour column and the name; constraints
-- and the check functions of 0037..0058 validate it like any other write.
create or replace function public.policy_rollback(p_policy_id uuid, p_version integer, p_actor uuid, p_note text default null)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_current public.policies;
  v_snap jsonb;
  r public.policies;
  v_result public.policies;
begin
  select * into v_current from public.policies where id = p_policy_id for update;
  if not found then
    raise exception 'policy % not found', p_policy_id using errcode = 'P0002';
  end if;
  select snapshot into v_snap from public.policy_versions
   where policy_id = p_policy_id and version = p_version and operation <> 'delete';
  if v_snap is null then
    raise exception 'version % of policy % not found', p_version, p_policy_id using errcode = 'P0002';
  end if;
  r := jsonb_populate_record(null::public.policies, v_snap);
  if public.policy_content_hash(r) = v_current.content_hash and r.name = v_current.name then
    raise exception 'policy % already matches version %', p_policy_id, p_version using errcode = '22023';
  end if;

  perform set_config('aegis.policy_restored_from', p_version::text, true);
  update public.policies set
    name = r.name, type = r.type, enabled = r.enabled,
    target_type = r.target_type, target_id = r.target_id, excluded_group_id = r.excluded_group_id,
    extensions = r.extensions, discovery_config = r.discovery_config, phishing_config = r.phishing_config,
    clipboard_config = r.clipboard_config, print_config = r.print_config, usb_config = r.usb_config,
    bluetooth_config = r.bluetooth_config, browser_upload_config = r.browser_upload_config,
    network_config = r.network_config, screenshot_config = r.screenshot_config,
    user_activity_config = r.user_activity_config,
    updated_by = p_actor, change_note = coalesce(nullif(btrim(p_note), ''), format('rollback to version %s', p_version)),
    updated_at = now()
  where id = p_policy_id
  returning * into v_result;
  perform set_config('aegis.policy_restored_from', '', true);
  return to_jsonb(v_result);
end;
$$;

revoke all on function public.policy_rollback(uuid, integer, uuid, text) from public, anon, authenticated;
grant execute on function public.policy_rollback(uuid, integer, uuid, text) to service_role;
revoke all on function public.policy_content(public.policies) from anon;
revoke all on function public.policy_content_hash(public.policies) from anon;
