// Composite user risk (pure). The behaviour score is an input and is never
// changed. composite = top + boost x (other parts) x (1 - top/100), where top is
// the largest of behaviour, event and incident parts. The signals overlap
// (anomalies come from events), so they are damped instead of added.
'use strict';
const { canonicalJson, sha256, levelFor } = require('./riskConfig');

const COMPOSITE_VERSION = 2; // 2: correlated incidents (incidentInput.js)
const DEFAULTS = Object.freeze({ windowDays: 7, halfLifeDays: 3, minEventScore: 25, repeatStep: 0.1,
  repeatMax: 3, sourceBoost: 0.15, partBoost: 0.25, medium: 25, high: 50, critical: 75 });
const RANGES = { windowDays: [1, 90], halfLifeDays: [0.1, 90], minEventScore: [0, 100], repeatStep: [0, 0.2],
  repeatMax: [0, 10], sourceBoost: [0, 0.5], partBoost: [0, 0.5], medium: [1, 100], high: [1, 100], critical: [1, 100] };

function resolveCompositeConfig(overrides = {}) {
  const c = { ...DEFAULTS, ...overrides };
  for (const [k, v] of Object.entries(c)) {
    if (!RANGES[k] || !Number.isFinite(v) || v < RANGES[k][0] || v > RANGES[k][1]) throw new TypeError(`composite risk: invalid ${k}`);
  }
  if (!(c.medium < c.high && c.high < c.critical)) throw new TypeError('composite risk: levels must ascend');
  return Object.freeze(c);
}

const DAY = 86400000;
const round = (n) => Math.round(Math.min(100, Math.max(0, n)));

// events: { key, score, source, occurredAt, groupKey?, formulaVersion? }
//   key identifies one event; groupKey one activity (print job, USB connection).
// incidents: { id, score, occurredAt, eventKeys[] }
// behaviour: the stored UEBA snapshot { status, score } or null.
// eventMultiplier: device importance, for the event part only.
function computeCompositeRisk({ behaviour = null, events = [], incidents = [] }, config = resolveCompositeConfig(), { asOf, eventMultiplier = 1 } = {}) {
  const now = Date.parse(asOf);
  if (Number.isNaN(now)) throw new TypeError('composite risk: asOf is required');
  const decayed = (x) => {
    const age = now - Date.parse(x.occurredAt);
    if (!Number.isFinite(x.score) || !(age >= 0 && age < config.windowDays * DAY)) return null;
    return x.score * 0.5 ** (age / DAY / config.halfLifeDays);
  };

  const live = incidents.map((i) => ({ ...i, value: decayed(i) })).filter((i) => i.value !== null);
  const claimed = new Set(live.flatMap((i) => i.eventKeys || []));

  const latest = new Map(); // one row per event: highest formula version
  for (const e of events) {
    const old = latest.get(e.key);
    if (!old || (e.formulaVersion || 0) > (old.formulaVersion || 0)) latest.set(e.key, e);
  }
  const groups = new Map(); // one value per activity; incident members excluded
  for (const e of latest.values()) {
    const value = decayed(e);
    if (value === null || e.score < config.minEventScore || claimed.has(e.key)) continue;
    const g = e.groupKey || e.key;
    if (!groups.has(g) || value > groups.get(g).value) groups.set(g, { key: e.key, source: e.source, value });
  }
  const bySource = new Map();
  for (const g of groups.values()) bySource.set(g.source, [...(bySource.get(g.source) || []), g]);
  const sources = [...bySource].map(([source, list]) => {
    list.sort((a, b) => b.value - a.value);
    const extra = Math.min(list.length - 1, config.repeatMax);
    return { source, activities: list.length, top_event: list[0].key,
      value: Math.min(100, list[0].value * (1 + config.repeatStep * extra)) };
  }).sort((a, b) => b.value - a.value);

  const eventPart = sources.length
    ? Math.min(100, eventMultiplier * sources.reduce((sum, s, i) => sum + (i ? s.value * config.sourceBoost : s.value), 0)) : null;
  const incidentPart = live.length ? Math.max(...live.map((i) => i.value)) : null;
  const behaviourPart = behaviour?.status === 'scored' ? behaviour.score : null;
  const parts = [behaviourPart, eventPart, incidentPart].filter((v) => v !== null).sort((a, b) => b - a);

  const out = { formula_version: COMPOSITE_VERSION, config_hash: sha256(canonicalJson({ v: COMPOSITE_VERSION, config })),
    as_of: asOf, behaviour_status: behaviourPart === null ? 'insufficient_data' : 'scored',
    behaviour_score: behaviourPart, event_part: eventPart, incident_part: incidentPart, sources };
  if (!parts.length) return { ...out, status: 'insufficient_data', score: null, level: null };
  const [top, ...rest] = parts;
  const score = round(top + config.partBoost * rest.reduce((a, b) => a + b, 0) * (1 - top / 100));
  return { ...out, status: 'scored', score, level: levelFor(score, config) };
}

const compositeConfigHash = (config) => sha256(canonicalJson({ v: COMPOSITE_VERSION, config }));
module.exports = { compositeConfigHash, COMPOSITE_VERSION, resolveCompositeConfig, computeCompositeRisk };
