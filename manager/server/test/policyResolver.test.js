const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  policyMatchesEndpoint,
  isExcludedForEndpoint,
  resolveEffectivePolicies,
  computeResolvedHash,
} = require('../src/lib/policyResolver');

// Minimal fixtures -- only the fields resolveEffectivePolicies actually
// reads (id, type, target_type, target_id, enabled, updated_at,
// excluded_group_id) and the fields policyMatchesEndpoint reads on the
// endpoint side (id, group_id).
let nextId = 1;
function makePolicy(overrides) {
  return {
    id: `policy-${nextId++}`,
    type: 'block_file_copy',
    enabled: true,
    target_type: 'all',
    target_id: null,
    excluded_group_id: null,
    updated_at: '2026-01-01T00:00:00.000Z',
    ...overrides,
  };
}

const IT_GROUP = 'group-it';
const SALES_GROUP = 'group-sales';

const itEndpoint = { id: 'endpoint-it-1', group_id: IT_GROUP };
const salesEndpoint = { id: 'endpoint-sales-1', group_id: SALES_GROUP };
const ungroupedEndpoint = { id: 'endpoint-none-1', group_id: null };

describe('isExcludedForEndpoint', () => {
  test('false when the policy has no excluded_group_id', () => {
    const policy = makePolicy({ excluded_group_id: null });
    assert.equal(isExcludedForEndpoint(policy, itEndpoint), false);
  });

  test('false when the endpoint has no group, even if excluded_group_id is set', () => {
    const policy = makePolicy({ excluded_group_id: IT_GROUP });
    assert.equal(isExcludedForEndpoint(policy, ungroupedEndpoint), false);
  });

  test('true when excluded_group_id matches the endpoint group', () => {
    const policy = makePolicy({ excluded_group_id: IT_GROUP });
    assert.equal(isExcludedForEndpoint(policy, itEndpoint), true);
  });

  test('false when excluded_group_id does not match the endpoint group', () => {
    const policy = makePolicy({ excluded_group_id: IT_GROUP });
    assert.equal(isExcludedForEndpoint(policy, salesEndpoint), false);
  });
});

describe('resolveEffectivePolicies -- non-exclusion regression coverage', () => {
  test('device-targeted beats group-targeted beats all-targeted', () => {
    const allPolicy = makePolicy({ id: 'p-all', target_type: 'all', updated_at: '2026-01-03T00:00:00.000Z' });
    const groupPolicy = makePolicy({
      id: 'p-group',
      target_type: 'group',
      target_id: IT_GROUP,
      updated_at: '2026-01-02T00:00:00.000Z',
    });
    const devicePolicy = makePolicy({
      id: 'p-device',
      target_type: 'device',
      target_id: itEndpoint.id,
      updated_at: '2026-01-01T00:00:00.000Z',
    });

    const winners = resolveEffectivePolicies([allPolicy, groupPolicy, devicePolicy], itEndpoint);
    assert.equal(winners.length, 1);
    assert.equal(winners[0].id, 'p-device');
  });

  test('ties at the same specificity break on most-recently-updated', () => {
    const older = makePolicy({ id: 'p-older', updated_at: '2026-01-01T00:00:00.000Z' });
    const newer = makePolicy({ id: 'p-newer', updated_at: '2026-01-02T00:00:00.000Z' });

    const winners = resolveEffectivePolicies([older, newer], itEndpoint);
    assert.equal(winners.length, 1);
    assert.equal(winners[0].id, 'p-newer');
  });

  test('a policy targeting a different device/group does not match at all', () => {
    const otherDevice = makePolicy({ target_type: 'device', target_id: 'someone-else' });
    const otherGroup = makePolicy({ target_type: 'group', target_id: SALES_GROUP });

    const winners = resolveEffectivePolicies([otherDevice, otherGroup], itEndpoint);
    assert.equal(winners.length, 0);
  });
});

describe('resolveEffectivePolicies -- exclusion tie-break fix', () => {
  // The bug: two same-specificity policies of one type, one excludes the
  // endpoint's group and one doesn't. The excluding one being more
  // recently updated must NOT make it win the tie-break and exclude the
  // endpoint outright -- the non-excluding sibling should win instead.
  test('a non-excluding sibling wins over a more-recently-updated excluding one at the same tier', () => {
    const excludesIt = makePolicy({
      id: 'p-excludes-it',
      target_type: 'all',
      excluded_group_id: IT_GROUP,
      updated_at: '2026-01-05T00:00:00.000Z', // most recent -- would win the old tie-break
    });
    const doesNotExclude = makePolicy({
      id: 'p-open',
      target_type: 'all',
      excluded_group_id: null,
      updated_at: '2026-01-01T00:00:00.000Z', // older -- would lose the old tie-break
    });

    const winners = resolveEffectivePolicies([excludesIt, doesNotExclude], itEndpoint);
    assert.equal(winners.length, 1);
    assert.equal(winners[0].id, 'p-open', 'the non-excluding sibling must win for the excluded endpoint');
  });

  test('the same two policies: the excluding one still wins normally for an endpoint it does not exclude', () => {
    const excludesIt = makePolicy({
      id: 'p-excludes-it',
      target_type: 'all',
      excluded_group_id: IT_GROUP,
      updated_at: '2026-01-05T00:00:00.000Z',
    });
    const doesNotExclude = makePolicy({
      id: 'p-open',
      target_type: 'all',
      excluded_group_id: null,
      updated_at: '2026-01-01T00:00:00.000Z',
    });

    const winners = resolveEffectivePolicies([excludesIt, doesNotExclude], salesEndpoint);
    assert.equal(winners.length, 1);
    assert.equal(winners[0].id, 'p-excludes-it', 'normal tie-break applies when exclusion is not in play');
  });

  test('every candidate at every tier excluding the endpoint resolves to no winner (not an error, not a fallback to nothing)', () => {
    const excludingAll = makePolicy({ id: 'p-all-ex', target_type: 'all', excluded_group_id: IT_GROUP });
    const excludingGroup = makePolicy({
      id: 'p-group-ex',
      target_type: 'group',
      target_id: IT_GROUP,
      excluded_group_id: IT_GROUP,
    });
    const excludingDevice = makePolicy({
      id: 'p-device-ex',
      target_type: 'device',
      target_id: itEndpoint.id,
      excluded_group_id: IT_GROUP,
    });

    const winners = resolveEffectivePolicies([excludingAll, excludingGroup, excludingDevice], itEndpoint);
    assert.equal(winners.length, 0);
  });

  test('a fully-excluded top tier falls through to a non-excluded lower tier', () => {
    const excludingDevice = makePolicy({
      id: 'p-device-ex',
      target_type: 'device',
      target_id: itEndpoint.id,
      excluded_group_id: IT_GROUP,
    });
    const openGroup = makePolicy({
      id: 'p-group-open',
      target_type: 'group',
      target_id: IT_GROUP,
      excluded_group_id: null,
    });

    const winners = resolveEffectivePolicies([excludingDevice, openGroup], itEndpoint);
    assert.equal(winners.length, 1);
    assert.equal(winners[0].id, 'p-group-open');
  });

  test('a fully-excluded top tier and a partially-excluded middle tier still fall through correctly', () => {
    // Device tier: single candidate, excludes IT -> tier fully excluded.
    const excludingDevice = makePolicy({
      id: 'p-device-ex',
      target_type: 'device',
      target_id: itEndpoint.id,
      excluded_group_id: IT_GROUP,
    });
    // Group tier: two candidates, one excludes IT (and is newer), one doesn't.
    const excludingGroup = makePolicy({
      id: 'p-group-ex',
      target_type: 'group',
      target_id: IT_GROUP,
      excluded_group_id: IT_GROUP,
      updated_at: '2026-01-05T00:00:00.000Z',
    });
    const openGroup = makePolicy({
      id: 'p-group-open',
      target_type: 'group',
      target_id: IT_GROUP,
      excluded_group_id: null,
      updated_at: '2026-01-01T00:00:00.000Z',
    });

    const winners = resolveEffectivePolicies([excludingDevice, excludingGroup, openGroup], itEndpoint);
    assert.equal(winners.length, 1);
    assert.equal(winners[0].id, 'p-group-open', 'group tier is not fully excluded, so it must not fall through to all/nothing');
  });

  test('different policy types resolve independently -- exclusion in one type does not affect another', () => {
    const excludedFileCopy = makePolicy({
      id: 'p-file-copy',
      type: 'block_file_copy',
      target_type: 'all',
      excluded_group_id: IT_GROUP,
    });
    const openUsbStorage = makePolicy({
      id: 'p-usb-storage',
      type: 'block_usb_storage',
      target_type: 'all',
      excluded_group_id: null,
    });

    const winners = resolveEffectivePolicies([excludedFileCopy, openUsbStorage], itEndpoint);
    assert.equal(winners.length, 1);
    assert.equal(winners[0].id, 'p-usb-storage');
  });
});

describe('computeResolvedHash', () => {
  test('is order-independent over the winners array', () => {
    const a = makePolicy({ id: 'p-a', type: 'block_usb_storage' });
    const b = makePolicy({ id: 'p-b', type: 'block_file_copy' });
    assert.equal(computeResolvedHash([a, b]), computeResolvedHash([b, a]));
  });

  test('changes when the winning set changes', () => {
    const a = makePolicy({ id: 'p-a', type: 'block_usb_storage' });
    const b = makePolicy({ id: 'p-b', type: 'block_file_copy' });
    assert.notEqual(computeResolvedHash([a]), computeResolvedHash([a, b]));
  });
});

describe('policyMatchesEndpoint (sanity, unchanged by this fix)', () => {
  test('an "all" policy matches every endpoint', () => {
    assert.equal(policyMatchesEndpoint(makePolicy({ target_type: 'all' }), itEndpoint), true);
  });

  test('a "group" policy only matches endpoints in that group', () => {
    const policy = makePolicy({ target_type: 'group', target_id: IT_GROUP });
    assert.equal(policyMatchesEndpoint(policy, itEndpoint), true);
    assert.equal(policyMatchesEndpoint(policy, salesEndpoint), false);
    assert.equal(policyMatchesEndpoint(policy, ungroupedEndpoint), false);
  });
});
