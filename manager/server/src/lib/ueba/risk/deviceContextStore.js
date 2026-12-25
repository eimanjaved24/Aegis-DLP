// Saves what an administrator records about a device. Apart from deviceContext.js
// so the pure scoring code does not load the database client.
'use strict';
const readModel = require('../api/readModel');
const { UUID_RE } = require('../identity');
const { CRITICALITY } = require('./deviceContext');

// Changes only the fields that are given; null or '' clears one. Returns
// { before, after }, or null for an unknown endpoint.
async function saveAssetContext(client, endpointId, patch) {
  const bad = (m) => { throw new readModel.UebaInputError(m); };
  if (!UUID_RE.test(endpointId)) bad('endpointId must be a UUID');
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) bad('a JSON object is required');
  const limits = { owner_name: 200, department: 100, criticality: 20 };
  const change = {};
  for (const [k, v] of Object.entries(patch)) {
    if (!(k in limits)) bad(`unknown field ${k}`);
    if (v !== null && typeof v !== 'string') bad(`${k} must be text or null`);
    const text = v === null ? null : v.trim() || null;
    if (text && text.length > limits[k]) bad(`${k} must be at most ${limits[k]} characters`);
    change[k] = text;
  }
  if (!Object.keys(change).length) bad('nothing to change');
  if (change.criticality && !CRITICALITY.includes(change.criticality)) bad(`criticality must be one of ${CRITICALITY.join(', ')}`);

  const found = await client.from('endpoints').select('id').eq('id', endpointId).limit(1);
  if (found.error) throw new Error(`endpoints: ${found.error.message}`);
  if (!found.data.length) return null;
  const read = await client.from('endpoint_asset_context').select('criticality,owner_name,department').eq('endpoint_id', endpointId).limit(1);
  if (read.error) throw new Error(`endpoint_asset_context: ${read.error.message}`);
  const before = read.data[0] || { criticality: null, owner_name: null, department: null };
  const after = { ...before, ...change };
  const { error } = await client.from('endpoint_asset_context')
    .upsert({ endpoint_id: endpointId, ...after, updated_at: new Date().toISOString() }, { onConflict: 'endpoint_id' });
  if (error) throw new Error(`endpoint_asset_context: ${error.message}`);
  return { before, after };
}

module.exports = { saveAssetContext };
