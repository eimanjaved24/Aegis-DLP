// Versioned, validated risk settings: { event, user, device } overrides applied
// on top of the code defaults. Changes create a new immutable version.
'use strict';
const { resolveEventConfig, eventConfigHash } = require('./eventRisk');
const { resolveCompositeConfig, compositeConfigHash } = require('./compositeRisk');
const { resolveEnforcementConfig } = require('./autoEnforcement');

const CACHE_MS = 30000;
let cache = null;
const resetSettingsCache = () => { cache = null; };

class SettingsError extends Error {}

// Returns the resolved configs, or throws SettingsError (never silently coerces).
function resolveSettings(settings = {}) {
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)) throw new SettingsError('settings must be an object');
  for (const k of Object.keys(settings)) if (!['event', 'user', 'device', 'session', 'enforcement'].includes(k)) throw new SettingsError(`unknown settings group ${k}`);
  try {
    return { event: resolveEventConfig(settings.event), user: resolveCompositeConfig(settings.user),
      device: resolveCompositeConfig(settings.device),
      // a session is bounded, so by default its events barely decay
      session: resolveCompositeConfig({ windowDays: 90, halfLifeDays: 90, ...settings.session }),
      // automatic lock / clipboard lockdown at a threshold (off by default)
      enforcement: resolveEnforcementConfig(settings.enforcement) };
  } catch (err) {
    throw new SettingsError(err.message);
  }
}

async function getActiveSettings(client, now = Date.now()) {
  if (cache && now - cache.at < CACHE_MS) return cache.value;
  const { data, error } = await client.from('risk_settings_versions').select('version,settings')
    .order('version', { ascending: false }).limit(1);
  if (error) throw new Error(`risk_settings_versions: ${error.message}`);
  const row = data[0] || { version: 0, settings: {} }; // version 0 = code defaults
  const value = { version: row.version, settings: row.settings, resolved: resolveSettings(row.settings) };
  cache = { at: now, value };
  return value;
}

async function saveSettings(client, actorId, settings, note) {
  const resolved = resolveSettings(settings);
  if (note !== undefined && (typeof note !== 'string' || note.length > 500)) throw new SettingsError('note must be text up to 500 characters');
  const current = await getActiveSettings(client, Infinity);
  const row = { version: current.version + 1, settings, event_config_hash: eventConfigHash(resolved.event),
    user_config_hash: compositeConfigHash(resolved.user), device_config_hash: compositeConfigHash(resolved.device),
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

module.exports = { SettingsError, resolveSettings, getActiveSettings, saveSettings, listVersions, resetSettingsCache };
