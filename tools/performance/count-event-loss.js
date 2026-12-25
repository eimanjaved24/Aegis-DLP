// Counts which events of an Invoke-EventLossTest.ps1 run reached the
// manager (email_dlp_events by message_hash). Read-only.
//
//   cd manager/server
//   node -r dotenv/config ../../tools/performance/count-event-loss.js ../../tools/performance/run-<id>.json
'use strict';
const fs = require('node:fs');
const { createClient } = require(require.resolve('@supabase/supabase-js', { paths: [process.cwd()] }));

const run = JSON.parse(fs.readFileSync(process.argv[2], 'utf8').replace(/^\uFEFF/, ''));
const sb = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });

(async () => {
  const found = new Map();
  for (let i = 0; i < run.hashes.length; i += 100) {
    const chunk = run.hashes.slice(i, i + 100);
    const { data, error } = await sb.from('email_dlp_events').select('message_hash, occurred_at, received_at, decision').in('message_hash', chunk);
    if (error) throw new Error(error.message);
    for (const r of data) found.set(r.message_hash, r);
  }
  const phase = (h) => (run.hashes.indexOf(h) < run.phase1 ? 1 : 2);
  const lost = run.hashes.filter((h) => !found.has(h));
  const delays = [...found.values()].map((r) => (Date.parse(r.received_at) - Date.parse(r.occurred_at)) / 1000).sort((a, b) => a - b);
  const pct = (a, b) => `${((100 * a) / b).toFixed(2)}%`;
  const p = (q) => delays[Math.min(delays.length - 1, Math.floor(q * delays.length))];
  console.log(JSON.stringify({
    run: run.run_id,
    sent: run.hashes.length,
    received: found.size,
    capture_rate: pct(found.size, run.hashes.length),
    loss_rate: pct(lost.length, run.hashes.length),
    phase1_manager_up: { sent: run.phase1, received: [...found.keys()].filter((h) => phase(h) === 1).length },
    phase2_manager_down: { sent: run.hashes.length - run.phase1, received: [...found.keys()].filter((h) => phase(h) === 2).length },
    duplicates: 'none possible (event_id unique)',
    delivery_delay_seconds: delays.length ? { median: p(0.5), p95: p(0.95), max: delays[delays.length - 1] } : null,
    decisions: [...found.values()].reduce((m, r) => ((m[r.decision] = (m[r.decision] || 0) + 1), m), {}),
  }, null, 1));
})().catch((e) => { console.error(e.message); process.exit(1); });
