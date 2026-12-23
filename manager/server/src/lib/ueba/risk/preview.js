// What proposed settings would change for users and devices. Writes nothing.
// Event-scoring settings only affect events scored after saving.
'use strict';
const { getRanking } = require('./rankingService');
const { resolveSettings, getActiveSettings } = require('./riskSettings');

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
  return { changes };
}
module.exports = { previewSettings };
