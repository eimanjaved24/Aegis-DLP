// Versioned, validated risk settings: { event, user, device } overrides applied
// on top of the code defaults. Changes create a new immutable version.
'use strict';
const { resolveEventConfig, eventConfigHash } = require('./eventRisk');
const { resolveCompositeConfig, compositeConfigHash } = require('./compositeRisk');
const { resolveEnforcementConfig } = require('./autoEnforcement');
const { resolveDeviceCriticality, deviceConfigHash } = require('./deviceContext');
const { DEFAULT_RISK_CONFIG, loadRiskConfigFromEnv, resolveRiskConfig } = require('./riskConfig');

const GROUPS = ['event', 'user', 'device', 'session', 'enforcement', 'behaviour', 'deviceCriticality', 'incidents'];

// Correlated incidents as a risk input (incidentInput.js). Off by default: it
// changes live scores and escalations.
function resolveIncidents(input = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new TypeError('incident settings must be an object');
  for (const k of Object.keys(input)) if (k !== 'enabled') throw new TypeError(`unknown incident setting ${k}`);
  if (input.enabled !== undefined && typeof input.enabled !== 'boolean') throw new TypeError('incidents enabled must be true or false');
  return Object.freeze({ enabled: input.enabled === true });
}

// Behaviour thresholds used to come only from UEBA_RISK_LEVELS. They still do
// until an administrator saves them here; saved values then win. An invalid
// environment is reported by the risk job and must not stop other settings.
function environmentLevels(env = process.env) {
  try { return loadRiskConfigFromEnv(env).levels; } catch { return DEFAULT_RISK_CONFIG.levels; }
}
function resolveBehaviour(input) {
  if (input !== undefined && (!input || typeof input !== 'object' || Array.isArray(input))) throw new TypeError('behaviour settings must be an object');
  return resolveRiskConfig({ levels: { ...environmentLevels(), ...input } }).levels;
}
const behaviourSource = (settings, env = process.env) => (settings?.behaviour ? 'settings' : env.UEBA_RISK_LEVELS ? 'environment' : 'default');

const CACHE_MS = 30000;
let cache = null;
const resetSettingsCache = () => { cache = null; };

class SettingsError extends Error {}

// Returns the resolved configs, or throws SettingsError (never silently coerces).
function resolveSettings(settings = {}) {
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)) throw new SettingsError('settings must be an object');
  for (const k of Object.keys(settings)) if (!GROUPS.includes(k)) throw new SettingsError(`unknown settings group ${k}`);
  try {
    return { event: resolveEventConfig(settings.event), user: resolveCompositeConfig(settings.user),
      device: resolveCompositeConfig(settings.device),
      // a session is bounded, so by default its events barely decay
      session: resolveCompositeConfig({ windowDays: 90, halfLifeDays: 90, ...settings.session }),
      // automatic lock / clipboard lockdown at a threshold (off by default)
      enforcement: resolveEnforcementConfig(settings.enforcement),
      behaviour: resolveBehaviour(settings.behaviour),
      deviceCriticality: resolveDeviceCriticality(settings.deviceCriticality),
      incidents: resolveIncidents(settings.incidents) };
  } catch (err) {
    throw new SettingsError(err.message);
  }
}

async function getActiveSettings(client, now = Date.now()) {
  if (cache && now - cache.at < CACHE_MS) return cache.value;
  const { data, error } = await client.from('risk_settings_versions').select('version,settings')
    .order('version', { ascending: false }).limit(1);
  if (error) throw Object.assign(new Error(`risk_settings_versions: ${error.message}`), { code: error.code });
  const row = data[0] || { version: 0, settings: {} }; // version 0 = code defaults
  const value = { version: row.version, settings: row.settings, resolved: resolveSettings(row.settings) };
  cache = { at: Number.isFinite(now) ? now : Date.now(), value }; // Infinity means "read now", not "keep forever"
  return value;
}

async function saveSettings(client, actorId, settings, note) {
  const resolved = resolveSettings(settings);
  if (note !== undefined && (typeof note !== 'string' || note.length > 500)) throw new SettingsError('note must be text up to 500 characters');
  const current = await getActiveSettings(client, Infinity);
  // all three behaviour thresholds are stored, so later environment changes cannot move one of them
  const stored = settings.behaviour ? { ...settings, behaviour: resolved.behaviour } : settings;
  const row = { version: current.version + 1, settings: stored, event_config_hash: eventConfigHash(resolved.event),
    user_config_hash: compositeConfigHash(resolved.user), device_config_hash: deviceConfigHash(resolved),
    session_config_hash: compositeConfigHash(resolved.session),
    note: note || null, created_by: actorId };
  const { error } = await client.from('risk_settings_versions').insert(row);
  resetSettingsCache();
  if (error) {
    if (error.code === '23505') throw new SettingsError('settings changed meanwhile; reload and retry');
    throw new Error(`risk_settings_versions: ${error.message}`);
  }
  return { version: row.version };
}

async function listVersions(client, limit = 20) {
  const { data, error } = await client.from('risk_settings_versions')
    .select('version,settings,event_config_hash,user_config_hash,device_config_hash,note,created_by,created_at')
    .order('version', { ascending: false }).limit(limit);
  if (error) throw new Error(`risk_settings_versions: ${error.message}`);
  return data;
}

module.exports = { behaviourSource, SettingsError, resolveSettings, getActiveSettings, saveSettings, listVersions, resetSettingsCache };
