// What proposed settings would change for users and devices. Writes nothing.
// Event-scoring settings only affect events scored after saving.
'use strict';
const { getRanking } = require('./rankingService');
const { resolveSettings, getActiveSettings } = require('./riskSettings');
const { levelFor } = require('./riskConfig');

// Behaviour thresholds change the level of a behaviour score, never the score.
async function behaviourChanges(client, before, after) {
  if (['medium', 'high', 'critical'].every((k) => before[k] === after[k])) return [];
  const { data, error } = await client.from('ueba_user_risk_state').select('user_id,score')
    .eq('status', 'scored').order('score', { ascending: false }).limit(1000);
  if (error) throw new Error(`ueba_user_risk_state: ${error.message}`);
  return data.map((r) => ({ kind: 'behaviour', id: r.user_id, name: `${r.user_id} (behaviour)`,
    from: { score: r.score, level: levelFor(r.score, before) }, to: { score: r.score, level: levelFor(r.score, after) } }))
    .filter((c) => c.from.level !== c.to.level);
}

async function previewSettings(client, settings, now = new Date()) {
  const proposed = { version: null, resolved: resolveSettings(settings) };
  const current = await getActiveSettings(client, Infinity);
  const changes = [];
  for (const kind of ['users', 'devices']) {
    const q = { kind, limit: 100 };
    const before = new Map((await getRanking(client, q, now, { settings: current })).items.map((i) => [i.id, i]));
    const after = new Map((await getRanking(client, q, now, { settings: proposed })).items.map((i) => [i.id, i]));
    for (const id of new Set([...before.keys(), ...after.keys()])) {
      const [a, b] = [before.get(id), after.get(id)];
      if (a?.score !== b?.score || a?.level !== b?.level) {
        changes.push({ kind, id, name: (b || a).name || id, from: a ? { score: a.score, level: a.level } : null,
          to: b ? { score: b.score, level: b.level } : null });
      }
    }
  }
  changes.push(...await behaviourChanges(client, current.resolved.behaviour, proposed.resolved.behaviour));
  return { changes };
}
module.exports = { previewSettings };
