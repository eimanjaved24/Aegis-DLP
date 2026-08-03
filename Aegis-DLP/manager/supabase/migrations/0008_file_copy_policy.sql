-- Endpoint DLP - Milestone 8: block_file_copy policy type + policy
-- exceptions ("everyone except IT").
--
-- Design notes:
--   * type's check constraint was unnamed in 0006_policies.sql
--     (`type text not null check (type in ('block_usb_storage'))`), so
--     Postgres auto-generated its name as `policies_type_check` (the
--     standard `<table>_<column>_check` convention for an unnamed
--     single-column check). The DROP below assumes that name; if it was
--     somehow created differently, look it up with
--     `select conname from pg_constraint where conrelid = 'public.policies'::regclass and contype = 'c';`
--     and adjust.
--   * extensions is only meaningful for type = 'block_file_copy' (null for
--     every other type). Stored normalized: lowercase, no leading '.' or
--     '*' (e.g. 'pdf', not '*.pdf' or '.PDF') -- the same convention
--     file_events.extension already uses (see migration 0007's
--     FileActivityWatcher.NormalizeExtension), so the agent can compare a
--     newly-created file's extension against a policy's blocked list with
--     a plain case-insensitive string match, no re-parsing needed on
--     either side. Express normalizes on write (routes/policies.js) so
--     this holds regardless of what the console form sends.
--   * excluded_group_id is the "except IT" mechanism: a real FK to
--     endpoint_groups (unlike target_id, this one is never polymorphic --
--     an exclusion is always a group, for every policy type), nullable,
--     ON DELETE SET NULL (deleting the excluded group just removes the
--     exclusion, same spirit as endpoints.group_id). Available on every
--     policy type, not just block_file_copy, per the milestone brief.
--   * Resolution: lib/policyResolver.js's resolveWinnerForType groups each
--     type's matching candidates by specificity tier and, starting from
--     the most specific tier, filters out any candidate whose
--     excluded_group_id matches the endpoint's group_id BEFORE the
--     most-recently-updated tie-break runs among what's left; only if a
--     whole tier is excluded does it fall through to the next, less
--     specific tier. (An earlier version of this logic resolved the winner
--     first and checked exclusion only against that winner, which let a
--     same-specificity excluding policy win the tie-break purely by being
--     more recently updated and wrongly withhold the type entirely, even
--     when a non-excluding sibling at the same specificity existed -- fixed
--     as a resolver-only change, no schema impact, see
--     manager/server/test/policyResolver.test.js for the regression test.)
--   * resolved_hash needs no dedicated change for this: it's computed from
--     whatever `winners` array resolveEffectivePolicies returns (see
--     computeResolvedHash in policyResolver.js), and that array already
--     reflects exclusion since the filtering happens inside
--     resolveEffectivePolicies itself, before any caller ever sees the
--     winners. Any edit to extensions/excluded_group_id also always bumps
--     the row's updated_at (routes/policies.js's PATCH handler sets it
--     unconditionally), which is what's actually hashed -- the same
--     "updated_at as change proxy" the hash already relied on for
--     target_type/target_id, not something new introduced here.

alter table public.policies
  drop constraint if exists policies_type_check;

alter table public.policies
  add constraint policies_type_check check (type in ('block_usb_storage', 'block_file_copy'));

alter table public.policies
  add column if not exists extensions text[];

alter table public.policies
  add column if not exists excluded_group_id uuid references public.endpoint_groups (id) on delete set null;

create index if not exists policies_excluded_group_id_idx on public.policies (excluded_group_id);

alter table public.policies
  drop constraint if exists policies_extensions_required_for_file_copy;

alter table public.policies
  add constraint policies_extensions_required_for_file_copy check (
    type <> 'block_file_copy' or (extensions is not null and array_length(extensions, 1) > 0)
  );
