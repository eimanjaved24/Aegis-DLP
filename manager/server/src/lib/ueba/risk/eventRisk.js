// Event risk (0..100): pure, deterministic, explainable. Separate from the UEBA
// behaviour score (riskScore.js), which is unchanged.
'use strict';
const { canonicalJson, sha256, levelFor } = require('./riskConfig');

const EVENT_RISK_VERSION = 2; // 2: enforcement-aware print/USB rules
const SOURCES = ['pii', 'file', 'clipboard', 'print', 'usb', 'browser_upload', 'phishing',
  'screenshot', 'bluetooth', 'network', 'application', 'session', 'webcam'];

// Initial, uncalibrated values. Source weights: 1.2 = data can leave the device
// or credentials are at stake; 1.0 = handling of data; 0.7 = context signals.
// 0.8 = data was found or copied but has not left the device: one such event,
// even with the agent's own score at 100, stays high and does not reach critical.
// The narrow 0.5..1.25 range stops one source overwhelming severity.
const DEFAULTS = Object.freeze({
  sourceWeights: { pii: 0.8, file: 1, clipboard: 0.8, print: 1, usb: 1.2, browser_upload: 1.2,
    phishing: 1.2, screenshot: 1, bluetooth: 0.9, network: 1, application: 0.7, session: 0.7, webcam: 1 },
  severityPoints: { informational: 5, low: 20, medium: 40, high: 65, critical: 85 },
  sensitivity: { public: 0.8, internal: 1, confidential: 1.2, restricted: 1.35 },
  confidence: { confirmed: 1, high: 0.9, medium: 0.75, low: 0.5, unknown: 0.7 },
  bonus: { policyViolation: 10, criticalDevice: 10, threatIntel: 10 },
  levels: { medium: 25, high: 50, critical: 75 },
});
const RANGES = { sourceWeights: [0.5, 1.25], severityPoints: [0, 100], sensitivity: [0.5, 1.5],
  confidence: [0, 1], bonus: [0, 20], levels: [1, 100] };

function resolveEventConfig(overrides = {}) {
  const config = {};
  for (const key of Object.keys(overrides)) if (!DEFAULTS[key]) throw new TypeError(`event risk: unknown setting ${key}`);
  for (const [group, defaults] of Object.entries(DEFAULTS)) {
    const merged = { ...defaults, ...overrides[group] };
    const [min, max] = RANGES[group];
    for (const [k, v] of Object.entries(merged)) {
      if (!(k in defaults) || !Number.isFinite(v) || v < min || v > max) throw new TypeError(`event risk: invalid ${group}.${k}`);
    }
    config[group] = Object.freeze(merged);
  }
  const s = config.severityPoints;
  if (!(s.informational <= s.low && s.low <= s.medium && s.medium <= s.high && s.high <= s.critical)) throw new TypeError('event risk: severityPoints must ascend');
  const l = config.levels;
  if (!(l.medium < l.high && l.high < l.critical)) throw new TypeError('event risk: levels must ascend');
  return Object.freeze(config);
}

const has = (o, k) => typeof k === 'string' && Object.hasOwn(o, k);

function scoreEvent(event, config = resolveEventConfig()) {
  if (!event || !SOURCES.includes(event.source) || !event.id) throw new TypeError('event risk: event needs id and a known source');
  const hash = sha256(canonicalJson({ version: EVENT_RISK_VERSION, config }));
  const out = { event_id: event.id, source: event.source, formula_version: EVENT_RISK_VERSION, config_hash: hash,
    key: `${event.source}:${event.id}:${hash}`, input_hash: sha256(canonicalJson(JSON.parse(JSON.stringify(event)))),
    user_attributed: Boolean(event.userId) };

  // A source may supply its own 0..100 score (Bluetooth does).
  const own = Number.isFinite(event.sourceScore) && event.sourceScore >= 0 && event.sourceScore <= 100;
  if (!own && !has(config.severityPoints, event.severity)) {
    return { ...out, status: 'insufficient_data', score: null, level: null, factors: [], missing: ['severity'] };
  }
  const missing = [];
  const factors = [];
  const base = own ? event.sourceScore : config.severityPoints[event.severity];
  factors.push({ factor: own ? 'source_score' : `severity:${event.severity}`, value: base });
  const multiply = (factor, value) => factors.push({ factor, multiplier: value });
  let score = base;
  const weight = config.sourceWeights[event.source];
  score *= weight; multiply(`source:${event.source}`, weight);
  if (has(config.sensitivity, event.sensitivity)) {
    const m = config.sensitivity[event.sensitivity];
    score *= m; multiply(`sensitivity:${event.sensitivity}`, m);
  } else missing.push('sensitivity');
  const confidence = has(config.confidence, event.confidence) ? event.confidence : 'unknown';
  if (confidence === 'unknown') missing.push('confidence');
  score *= config.confidence[confidence]; multiply(`confidence:${confidence}`, config.confidence[confidence]);

  for (const flag of Object.keys(config.bonus)) {
    // A source score already reflects that source's policy decision.
    if (event[flag] === true && !(own && flag === 'policyViolation')) {
      score += config.bonus[flag]; factors.push({ factor: flag, value: config.bonus[flag] });
    } else if (event[flag] === undefined) missing.push(flag);
  }
  score = Math.min(100, Math.max(0, Math.round(score)));
  // Informational events never escalate, whatever their source.
  if (!own && event.severity === 'informational') score = Math.min(score, config.levels.medium - 1);
  return { ...out, status: 'scored', score, level: levelFor(score, config.levels), factors, missing };
}

// One result per (source, id), so redelivered events are not counted twice.
function scoreEvents(events, config) {
  const seen = new Map();
  for (const e of events) seen.set(`${e.source}:${e.id}`, e);
  return [...seen.values()].map((e) => scoreEvent(e, config));
}

// bluetooth_device_events row (migration 0040) -> engine input.
function fromBluetoothRow(row) {
  return { id: row.id, source: 'bluetooth', deviceId: row.endpoint_id, userId: null,
    occurredAt: row.occurred_at, sourceScore: row.risk_score,
    confidence: row.identity_status === 'address' ? 'high' : 'low' };
}

const eventConfigHash = (config) => sha256(canonicalJson({ version: EVENT_RISK_VERSION, config }));
module.exports = { eventConfigHash, EVENT_RISK_VERSION, SOURCES, resolveEventConfig, scoreEvent, scoreEvents, fromBluetoothRow };
