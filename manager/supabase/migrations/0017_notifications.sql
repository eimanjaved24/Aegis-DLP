-- Endpoint DLP - Round 3, Part B: notification delivery channels (spec
-- section O).
--
-- NOTE ON NUMBERING: originally written as 0016, shifted to 0017 because
-- 0016_agent_updates.sql (this same branch's Part A) now occupies 0016
-- after the renumber described in that file's header. Depends on
-- alerts.type's check constraint (0013) staying as-is; see below.
--
-- Design notes:
--   * config is jsonb, which nothing else in this schema uses (every other
--     per-type "extra fields" case -- policies.extensions, file events'
--     location_type -- got a typed column instead). Deliberate exception
--     here: the three channel types need genuinely different shapes (email
--     wants smtp_host/port/user/password/from_address, webhook wants just
--     a url, desktop wants nothing) and that set will likely grow (a future
--     Slack/Teams-specific integration, SMS per the deferred spec item).
--     Typed columns would mean a sparse, ever-widening table; jsonb keeps
--     each channel's shape contained to its own rows and adding a new
--     channel type later needs no migration. Express validates the
--     expected keys per type on write (see routes/notificationSettings.js)
--     since a check constraint can't easily enforce jsonb shape.
--   * notification_channels read access is admin+ only (current_user_role()
--     in ('admin','super_admin')), NOT the usual "any authenticated role
--     meeting session_meets_role_requirements()" used elsewhere (policies,
--     alerts, incidents) -- config can hold an SMTP password, and that
--     shouldn't be readable by an auditor/read_only session just because
--     they're logged in. This is the one table in the schema so far with a
--     narrower read policy than the norm; flagging it explicitly since it
--     departs from every other table's pattern.
--   * SMTP passwords are stored as plaintext inside config as of this
--     migration -- nodemailer needs the plaintext to authenticate, and
--     there's no encryption-at-rest helper in this codebase yet to lean
--     on. The admin+-only read policy above plus the service-role-only
--     write path are the mitigations for v1; revisit before any real
--     production use, same spirit as the "no retention/pruning" caveat on
--     alerts (migration 0013).
--   * notification_rules.alert_type reuses alerts.type's exact check
--     constraint (migration 0013: 'incident_created', 'agent_offline',
--     'policy_changed') so a rule can never reference a type that doesn't
--     exist. If alerts.type is ever widened, this constraint needs the
--     same ALTER in a later migration -- same one-line-widen spirit as
--     every other enumerated column in this schema.
--   * unique (alert_type, channel_id) prevents an admin from accidentally
--     creating the same rule twice (which would just double-send).
--   * Neither table is published to supabase_realtime: both are
--     Settings-page config, edited rarely and refreshed on the admin's own
--     save action -- same "admin fetch, no live feed needed" reasoning as
--     incidents/agent_builds, not the alerts/agent_update_status live-feed
--     case.
--   * RLS write shape matches every other table here: no insert/update/
--     delete policies for anon/authenticated. All writes go through
--     POST/PATCH/DELETE /api/admin/notification-channels and
--     /api/admin/notification-rules (service role, admin+ gated via
--     requireRole, matching policies.js/agentBuilds.js).

-- ---------------------------------------------------------------------
-- notification_channels
-- ---------------------------------------------------------------------
create table if not exists public.notification_channels (
  id         uuid primary key default gen_random_uuid(),
  type       text not null check (type in ('email', 'webhook', 'desktop')),
  name       text not null,
  config     jsonb not null default '{}'::jsonb,
  enabled    boolean not null default true,
  created_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.notification_channels enable row level security;

drop policy if exists "admins can read notification_channels" on public.notification_channels;

create policy "admins can read notification_channels"
  on public.notification_channels
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'super_admin'));

-- No insert/update/delete policies for anon/authenticated: all writes go
-- through the Express service-role client, admin+ gated.

-- ---------------------------------------------------------------------
-- notification_rules
-- ---------------------------------------------------------------------
create table if not exists public.notification_rules (
  id         uuid primary key default gen_random_uuid(),
  alert_type text not null check (alert_type in ('incident_created', 'agent_offline', 'policy_changed')),
  channel_id uuid not null references public.notification_channels (id) on delete cascade,
  enabled    boolean not null default true,
  created_at timestamptz not null default now(),
  unique (alert_type, channel_id)
);

-- This is the notifier's hot-path lookup ("which channels does this
-- alert_type map to") -- see lib/notifier.js.
create index if not exists notification_rules_alert_type_idx on public.notification_rules (alert_type);

alter table public.notification_rules enable row level security;

drop policy if exists "admins can read notification_rules" on public.notification_rules;

create policy "admins can read notification_rules"
  on public.notification_rules
  for select
  to authenticated
  using (public.current_user_role() in ('admin', 'super_admin'));

-- No insert/update/delete policies for anon/authenticated: all writes go
-- through the Express service-role client, admin+ gated.