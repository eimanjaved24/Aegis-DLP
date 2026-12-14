'use strict';
const { scoreEvents, fromBluetoothRow } = require('./eventRisk');

// Scores ingested bluetooth rows. Idempotent (insert, ignore conflicts) and
// never throws: a scoring failure must not reject the agent's events.
async function recordBluetoothRisk(supabase, rows) {
  try {
    const events = new Map();
    for (const row of rows) {
      if (!events.has(row.event_id)) events.set(row.event_id, { ...fromBluetoothRow({ ...row, id: row.event_id }) });
    }
    const list = [...events.values()];
    const records = scoreEvents(list).map((s) => ({
      source: s.source, source_event_id: s.event_id, endpoint_id: events.get(s.event_id).deviceId,
      occurred_at: events.get(s.event_id).occurredAt, status: s.status, score: s.score, level: s.level,
      formula_version: s.formula_version, config_hash: s.config_hash, input_hash: s.input_hash,
      factors: JSON.stringify(s.factors), missing: JSON.stringify(s.missing),
    }));
    const { error } = await supabase.from('event_risk_scores')
      .upsert(records, { onConflict: 'source,source_event_id,config_hash', ignoreDuplicates: true });
    if (error) throw new Error(error.message);
    return true;
  } catch (err) {
    console.error('[event-risk] bluetooth scoring failed:', err.message);
    return false;
  }
}
module.exports = { recordBluetoothRisk };
