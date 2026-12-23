// Security Intelligence screens: the display helpers and a guard that every word the
// engine can emit has a plain-language label. (The helpers are ES modules shared with the browser.)
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { SOURCE_TABLES, SOURCE_MODULES, SEVERITIES } = require('../src/lib/central/constants');
const { LINK_WEIGHTS } = require('../src/lib/central/correlationRules');

const load = () => import('../../frontend/src/lib/centralView.js');

test('every engine vocabulary word has a label', async () => {
  const v = await load();
  for (const m of SOURCE_MODULES) assert.ok(v.MODULE_LABEL[m], `module ${m}`);
  for (const t of Object.keys(SOURCE_TABLES)) assert.ok(v.SOURCE_TABLE_LABEL[t], `source table ${t}`);
  for (const s of SEVERITIES) assert.ok(v.SEVERITY_LABEL[s] && v.SEVERITY_STYLE[s], `severity ${s}`);
  for (const a of ['confirmed', 'inferred', 'device_level', 'unresolved']) assert.ok(v.ATTRIBUTION_LABEL[a] && v.ATTRIBUTION_STYLE[a] && v.ATTRIBUTION_HINT[a], a);
  for (const s of ['strong', 'moderate', 'weak']) assert.ok(v.STRENGTH_LABEL[s] && v.STRENGTH_STYLE[s], s);
  for (const s of ['open', 'investigating', 'resolved', 'false_positive']) assert.ok(v.STATUS_LABEL[s] && v.STATUS_STYLE[s], s);
  for (const k of ['created', 'attached', 'updated', 'escalated', 'reopened', 'skipped']) assert.ok(v.HISTORY_LABEL[k], k);
  for (const k of ['confirmed', 'inferred', 'unresolved', 'conflict']) assert.ok(v.IDENTITY_LABEL[k], k);
});

test('every link kind and evidence role the correlation rules can produce has a label', async () => {
  const v = await load();
  const rules = fs.readFileSync(path.join(__dirname, '..', 'src', 'lib', 'central', 'correlationRules.js'), 'utf8');
  const bases = new Set([...Object.keys(LINK_WEIGHTS), 'same_user_confirmed', 'same_user_inferred', 'event_count', 'modules']);
  for (const m of rules.matchAll(/basis: '([a-z_]+)'/g)) bases.add(m[1]);
  for (const b of bases) assert.ok(v.LINK_LABEL[b], `link kind ${b}`);
  const roles = new Set([...rules.matchAll(/role: '([a-z_]+)'/g)].map((m) => m[1]));
  assert.ok(roles.size >= 8);
  for (const r of roles) assert.ok(v.ROLE_LABEL[r], `role ${r}`);
});

test('source health, headline numbers and the timeline query', async () => {
  const v = await load();
  assert.equal(v.sourceHealth({ missing: 0, consecutive_failures: 0, last_error: null }), 'ok');
  assert.equal(v.sourceHealth({ missing: 5, consecutive_failures: 0, last_error: null }), 'catching_up');
  assert.equal(v.sourceHealth({ missing: 0, consecutive_failures: 2, last_error: 'x' }), 'failing');
  const t = v.overviewTiles({
    sources: [{ missing: 4, consecutive_failures: 0 }, { missing: 0, consecutive_failures: 1, last_error: 'e' }],
    pipeline: { events_24h: 10, unclassified: 1, unenriched: 2 }, attribution_24h: { confirmed: 1, unresolved: 3 },
    incidents: { by_status: { open: 2 } }, correlation: { open_groups: 5 }, rejections: { count_24h: 7 },
  });
  assert.deepEqual(t, { events24h: 10, backlog: 4, stuck: 3, openIncidents: 2, openGroups: 5, unresolvedPercent: 75, rejected24h: 7, failingSources: 1 });
  assert.deepEqual(v.overviewTiles({}), { events24h: 0, backlog: 0, stuck: 0, openIncidents: 0, openGroups: 0, unresolvedPercent: 0, rejected24h: 0, failingSources: 0 });
  assert.deepEqual(v.timelineQuery({ ...v.EMPTY_TIMELINE_FILTERS, from: '2026-12-01', to: '2026-12-02', min_severity: 'high', user_id: ' CORP\\a ' }),
    { from: '2026-12-01T00:00:00.000Z', to: '2026-12-02T23:59:59.999Z', min_severity: 'high', user_id: 'CORP\\a' });
  assert.deepEqual(v.timelineQuery(v.EMPTY_TIMELINE_FILTERS), {});
});

test('confirmed versus inferred is stated plainly and never overstated', async () => {
  const v = await load();
  const ev = (attr, id) => ({ event: { user_attribution: attr, user_id: id } });
  const g = (evidence, breakdown) => ({ identity_status: 'inferred', evidence, score: { breakdown }, limitations: ['x'] });
  const a = v.confirmedVsInferred(g([ev('inferred', 'a'), ev('inferred', 'a'), ev('unresolved', null)], [{ basis: 'sequence_close_in_time' }]));
  assert.deepEqual(a.confirmed, []);
  assert.equal(a.inferred.length, 2);
  assert.deepEqual(a.notKnown, ['x']);
  const b = v.confirmedVsInferred(g([ev('confirmed', 'a')], [{ basis: 'content_hash_match' }]));
  assert.equal(b.confirmed.length, 2);
  assert.match(b.confirmed[1], /Same file content/);
});
