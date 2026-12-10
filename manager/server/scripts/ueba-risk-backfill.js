// ueba-risk-backfill.js  (UEBA completion, Phase 5)
// Run with: node scripts/ueba-risk-backfill.js [options]     (from manager/server)
//
// Re-creates historical UEBA risk snapshots, one scored day at a time and
// oldest first, and carries each through the pipeline before the next:
// risk score -> behavioural alerts (when that snapshot becomes current) ->
// risk escalation. See docs/ueba-risk-pipeline.md ("Back-fill").
//
//   node scripts/ueba-risk-backfill.js --user 'acme\alice' --from 2026-11-01T00:00:00Z
//   node scripts/ueba-risk-backfill.js --all --from 2026-11-01T00:00:00Z --to 2026-12-01T00:00:00Z
//
// Options:
//   --user <id>      a user (repeatable)       --all   every user with stored observations
//   --from <iso>     first instant (required)  --to <iso>  end, exclusive (default: now)
//   --json           machine-readable summary
//
// Safe to run again at any time: every write is idempotent, and a rerun
// resumes where a failed or interrupted run stopped. It takes the risk job's
// database lease (ueba_risk_scoring), so it never runs alongside the job (or
// another back-fill); if the lease is held it exits with code 2. It reads the
// same environment as the job (UEBA_RISK_*, UEBA_ALERT_*,
// UEBA_RISK_ESCALATION_POLICY) and refuses to start if any is invalid.
//
// Notifications: alerts raised while back-filling notify like any other
// alert (Phase 3 bridge). Output carries counts and codes, never user ids.

'use strict';

const crypto = require('node:crypto');
const { backfillUserRisk } = require('../src/lib/ueba/pipeline/backfill');
const { listPipelineUsers } = require('../src/lib/ueba/pipeline/progress');
const { acquireLock, renewLock, releaseLock } = require('../src/lib/ueba/detection/lock');
const { JOB, loadPipelineConfigFromEnv } = require('../src/lib/ueba/risk/scheduler');
const { canonicalUserIdForQuery } = require('../src/lib/ueba/identity');
const { normalizeTime } = require('../src/lib/ueba/contract');

const LOCK_TTL_SECONDS = 900;

function parseArgs(argv) {
  const args = { users: [], all: false, from: null, to: undefined, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    const next = () => {
      i += 1;
      if (i >= argv.length) throw new Error(`${flag} needs a value`);
      return argv[i];
    };
    if (flag === '--user') {
      const id = canonicalUserIdForQuery(next());
      if (!id || id.length > 128) throw new Error('--user is not a valid user id');
      args.users.push(id);
    } else if (flag === '--all') args.all = true;
    else if (flag === '--from') args.from = next();
    else if (flag === '--to') args.to = next();
    else if (flag === '--json') args.json = true;
    else throw new Error(`unknown option: ${flag}`);
  }
  if (args.all === (args.users.length > 0)) throw new Error('give either --all or at least one --user');
  if (!args.from) throw new Error('--from is required');
  if (normalizeTime(args.from) === null) throw new Error('--from must be an ISO 8601 time with an offset, e.g. 2026-11-01T00:00:00Z');
  if (args.to !== undefined && normalizeTime(args.to) === null) throw new Error('--to must be an ISO 8601 time with an offset');
  if (Date.parse(args.to || new Date().toISOString()) <= Date.parse(args.from)) throw new Error('--to must be after --from');
  if (Date.parse(args.to || new Date().toISOString()) - Date.parse(args.from) > 366 * 86400000) throw new Error('the range may not exceed 366 days');
  return args;
}

async function* usersOf(client, args) {
  if (!args.all) {
    yield* [...new Set(args.users)];
    return;
  }
  let after = null;
  for (;;) {
    // eslint-disable-next-line no-await-in-loop
    const page = await listPipelineUsers(client, { after, limit: 500 });
    if (!page.ok) throw new Error(`could not list users (${page.reason})`);
    yield* page.users;
    if (!page.more || page.users.length === 0) return;
    after = page.users[page.users.length - 1];
  }
}

// -> { exitCode, summary }. deps: { owner, now, config }
async function runBackfill(client, args, deps = {}) {
  const config = deps.config || loadPipelineConfigFromEnv(process.env);
  const owner = deps.owner || `backfill-${process.pid}-${crypto.randomUUID()}`;
  const lock = await acquireLock(client, JOB, owner, LOCK_TTL_SECONDS);
  if (lock.error) return { exitCode: 1, summary: { status: 'failed', reason: 'lock_unavailable' } };
  if (!lock.acquired) return { exitCode: 2, summary: { status: 'skipped', reason: 'lock_held' } };

  const summary = {
    status: 'completed', users: 0, users_failed: 0, instants: 0, processed: 0,
    historical: 0, snapshots_changed: 0, escalations_recorded: 0, alerts_created: 0, failure_codes: {},
  };
  try {
    for await (const userId of usersOf(client, args)) {
      summary.users += 1;
      // eslint-disable-next-line no-await-in-loop
      const r = await backfillUserRisk(client, userId, {
        ...config, from: args.from, to: args.to, now: deps.now,
      });
      summary.instants += r.instants || 0;
      summary.processed += r.processed || 0;
      summary.historical += r.historical || 0;
      summary.snapshots_changed += r.snapshots_changed || 0;
      summary.escalations_recorded += r.escalations_recorded || 0;
      summary.alerts_created += r.alerts_created || 0;
      if (!r.ok) {
        summary.users_failed += 1;
        const f = r.failure || { stage: r.stage, reason: r.reason };
        const key = `${f.stage}:${f.reason}`;
        summary.failure_codes[key] = (summary.failure_codes[key] || 0) + 1;
      }
      // eslint-disable-next-line no-await-in-loop
      const renewed = await renewLock(client, JOB, owner, LOCK_TTL_SECONDS);
      if (!renewed.renewed) {
        summary.status = 'lease_lost';
        break;
      }
    }
  } finally {
    await releaseLock(client, JOB, owner);
  }
  const exitCode = summary.status !== 'completed' || summary.users_failed > 0 ? 1 : 0;
  return { exitCode, summary };
}

async function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`ueba-risk-backfill: ${err.message}`);
    process.exit(64);
  }
  require('dotenv').config();
  const { supabase } = require('../src/lib/supabaseClient');
  try {
    const { exitCode, summary } = await runBackfill(supabase, args);
    if (args.json) console.log(JSON.stringify(summary));
    else {
      console.log(`status ${summary.status}: ${summary.users} user(s), ${summary.processed}/${summary.instants} instant(s) processed`);
      if (summary.reason) console.log(`reason: ${summary.reason}`);
      if (summary.users_failed > 0) console.log(`failed users: ${summary.users_failed} ${JSON.stringify(summary.failure_codes)} -- rerun to resume`);
    }
    process.exit(exitCode);
  } catch (err) {
    console.error(`ueba-risk-backfill: ${err.message}`);
    process.exit(1);
  }
}

if (require.main === module) main();

module.exports = { parseArgs, runBackfill };
