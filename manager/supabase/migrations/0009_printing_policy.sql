-- Endpoint DLP - Milestone 9: block_printing policy type.
--
-- Design notes:
--   * type's check constraint is named policies_type_check (see 0008's
--     note on how that name was derived/confirmed). Same drop/recreate
--     pattern as 0008 -- Postgres has no ADD VALUE for inline check
--     constraints, so widening the allowed set means dropping and
--     recreating the whole constraint, not altering it in place.
--   * No new columns. block_printing needs no type-specific config for
--     v1 -- enabled, target_type/target_id, and excluded_group_id (already
--     present on every policy type since 0008) are the whole shape.
--     Printer allowlisting by name/vendor ID is an explicitly out-of-scope
--     future enhancement (see the printing-control milestone brief), so
--     there's no block_file_copy-style "extensions required" companion
--     constraint here -- there's nothing type-specific to require yet.
--   * excluded_group_id, its FK/index, and the exclusion-resolution logic
--     in policyResolver.js all already apply to every policy type per
--     0008's design (not just block_file_copy), so block_printing gets
--     "except IT"-style exclusions for free -- no resolver change needed.
--   * resolved_hash: same as 0008 -- no dedicated change needed, since it's
--     computed from whatever resolveEffectivePolicies returns and that
--     already covers any type present in the policies table.

alter table public.policies
  drop constraint if exists policies_type_check;

alter table public.policies
  add constraint policies_type_check check (
    type in ('block_usb_storage', 'block_file_copy', 'block_printing')
  );