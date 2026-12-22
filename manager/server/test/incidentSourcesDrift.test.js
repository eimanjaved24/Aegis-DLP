// Guards against the three lists of incident sources drifting apart:
// the database check constraint, the API route's allowed filter values, and
// the frontend display labels. (Network, screenshot and correlation had drifted.)
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createMigratedDb } = require('./helpers/migratedDb');

let db;
before(async () => { ({ db } = await createMigratedDb()); });
after(async () => { await db.close(); });

const quoted = (text) => [...text.matchAll(/'([a-z_]+)'/g)].map((m) => m[1]).sort();

test('the route filter and the frontend labels list exactly the sources the database accepts', async () => {
  const def = (await db.query("select pg_get_constraintdef(oid) d from pg_constraint where conname = 'incidents_source_check'")).rows[0].d;
  const dbSources = quoted(def.replace(/::text/g, ''));
  assert.ok(dbSources.includes('correlation') && dbSources.includes('usb'));

  const route = fs.readFileSync(path.join(__dirname, '..', 'src', 'routes', 'incidents.js'), 'utf8');
  const routeBlock = route.match(/VALID_SOURCES = new Set\(\[([\s\S]*?)\]\)/)[1];
  assert.deepEqual(quoted(routeBlock), dbSources, 'routes/incidents.js VALID_SOURCES');

  const labels = fs.readFileSync(path.join(__dirname, '..', '..', 'frontend', 'src', 'components', 'incidentLabels.js'), 'utf8');
  const labelBlock = labels.match(/SOURCE_LABELS = \{([\s\S]*?)\};/)[1];
  const labelKeys = [...labelBlock.matchAll(/^\s*([a-z_]+):/gm)].map((m) => m[1]).sort();
  assert.deepEqual(labelKeys, dbSources, 'incidentLabels.js SOURCE_LABELS');
});
