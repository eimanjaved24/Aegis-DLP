#!/usr/bin/env node
// Shows which event sources received a stored risk score recently. READ ONLY.
//   node scripts/risk-live-check.js [--minutes 60]
// Steps for each source: docs/RISK_LIVE_CHECKS.md
'use strict';

const SOURCES = ['pii', 'phishing', 'screenshot', 'network', 'clipboard', 'print', 'usb', 'browser_upload', 'file', 'bluetooth', 'webcam'];

function parseMinutes(argv) {
  const i = argv.indexOf('--minutes');
  const n = i === -1 ? 60 : Number(argv[i + 1]);
  if (!Number.isInteger(n) || n < 1 || n > 43200) throw new TypeError('--minutes must be a whole number from 1 to 43200');
  return n;
}

async function check(client, minutes, now = new Date()) {
  const from = new Date(now.getTime() - minutes * 60000).toISOString();
  const get = async (q) => { const { data, error } = await q; if (error) throw new Error(error.message); return data || []; };
  const sources = await Promise.all(SOURCES.map(async (source) => {
    const rows = (await get(client.from('event_risk_scores').select('score,level,occurred_at,windows_session_id')
      .eq('source', source).gte('occurred_at', from).order('occurred_at', { ascending: false }).limit(200))).filter((r) => r.score !== null);
    const top = rows.reduce((a, r) => (a && a.score >= r.score ? a : r), null);
    return { source, scores: rows.length, highest: top ? `${top.score} ${top.level}` : '-', result: rows.length ? 'scored' : 'nothing yet' };
  }));
  const { getRanking } = require('../src/lib/ueba/risk/rankingService');
  const sessions = (await getRanking(client, { kind: 'sessions', days: 7 }, now)).items;
  return { from, sources, scored_sessions: sessions.length };
}

module.exports = { parseMinutes, check };

if (require.main === module) {
  (async () => {
    const minutes = parseMinutes(process.argv.slice(2));
    require('dotenv').config({ path: require('node:path').join(__dirname, '..', '.env'), quiet: true });
    const { supabase } = require('../src/lib/supabaseClient');
    const r = await check(supabase, minutes);
    console.log(`Risk scores since ${r.from}`);
    console.table(r.sources);
    console.log(`Scored Windows sessions in the last 7 days: ${r.scored_sessions}`);
  })().then(() => process.exit(0), (err) => { console.error(`failed: ${err.message}`); process.exit(1); });
}
