-- 0060: policy decision provenance on agent events.
-- docs/CENTRAL_POLICY_EVALUATOR.md, docs/POLICY_ENFORCEMENT_MIGRATION.md.
--
-- Additive, nullable. For each module routed through the agent's central
-- policy evaluator, its event table records WHICH VERSION of the policy a
-- decision was made under:
--   policy_version       policies.version at the time (0059)
--   policy_content_hash  policies.content_hash at the time (0059)
--   policy_decision_id   the evaluator's id for the decision
-- Null for events from older agents, from a policy without a version, and
-- for modules not yet migrated. Existing columns (policy_id, policy_hash =
-- the endpoint's resolved effective-set hash) are unchanged.
--
-- Requires 0059 only conceptually (no object dependency). The manager code
-- that accepts these fields must be deployed with this migration applied.

create or replace function public.policy_provenance_is_valid(p_version integer, p_content_hash text, p_decision_id uuid)
returns boolean
language sql
immutable
as $$
  select (p_version is null or p_version between 1 and 999999999)
     and (p_content_hash is null or p_content_hash ~ '^[0-9a-f]{64}$')
     -- a version and hash are only meaningful with the decision they describe
     and (p_decision_id is not null or (p_version is null and p_content_hash is null));
$$;

-- USB (pilot module).
alter table public.usb_device_events add column if not exists policy_version integer;
alter table public.usb_device_events add column if not exists policy_content_hash text;
alter table public.usb_device_events add column if not exists policy_decision_id uuid;
alter table public.usb_device_events drop constraint if exists usb_device_events_policy_provenance;
alter table public.usb_device_events add constraint usb_device_events_policy_provenance
  check (public.policy_provenance_is_valid(policy_version, policy_content_hash, policy_decision_id));
create index if not exists usb_device_events_policy_decision_idx
  on public.usb_device_events (policy_decision_id) where policy_decision_id is not null;

-- Bluetooth.
alter table public.bluetooth_device_events add column if not exists policy_version integer;
alter table public.bluetooth_device_events add column if not exists policy_content_hash text;
alter table public.bluetooth_device_events add column if not exists policy_decision_id uuid;
alter table public.bluetooth_device_events drop constraint if exists bluetooth_device_events_policy_provenance;
alter table public.bluetooth_device_events add constraint bluetooth_device_events_policy_provenance
  check (public.policy_provenance_is_valid(policy_version, policy_content_hash, policy_decision_id));
create index if not exists bluetooth_device_events_policy_decision_idx
  on public.bluetooth_device_events (policy_decision_id) where policy_decision_id is not null;

-- Print (print_events also holds legacy rows without a decision: all null).
alter table public.print_events add column if not exists policy_version integer;
alter table public.print_events add column if not exists policy_content_hash text;
alter table public.print_events add column if not exists policy_decision_id uuid;
alter table public.print_events drop constraint if exists print_events_policy_provenance;
alter table public.print_events add constraint print_events_policy_provenance
  check (public.policy_provenance_is_valid(policy_version, policy_content_hash, policy_decision_id));
create index if not exists print_events_policy_decision_idx
  on public.print_events (policy_decision_id) where policy_decision_id is not null;
