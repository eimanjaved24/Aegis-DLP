// Central engine, Phase 5: runs the correlation rules over newly classified
// events and stores groups and evidence. Creates no incident or alert.
//
// For each device that has new events, it loads a bounded pool of that device's
// classified events around them (one query), runs every rule in memory, and
// stores only the groups that contain at least one new event. Storing is
// idempotent: the same evidence leaves a group unchanged. Late events join the
// existing group of the same rule and device that shares an event with them.
//
// Opt-in: CENTRAL_CORRELATION_ENABLED=true (migration 0079; needs
// classification switched on, because rules read severity and policy results).

const { RULES, buildIndex, buildGroup } = require('./correlationRules');

const NUM_KEYS = { windowSeconds: [30, 604800], lookbackSeconds: [30, 604800], scanLagSeconds: [0, 86400] };
const INT_KEYS = { minEvents: [1, 1000], minModules: [1, 15], perModuleCap: [1, 1000] };

// Defaults plus CENTRAL_CORRELATION_CONFIG, for example
// {"sensitive_file_to_usb":{"windowSeconds":900},"critical_device_activity":{"enabled":false}}.
// Values that are out of range are ignored with a warning.
function loadCorrelationConfig(env = process.env, logger = console) {
  const config = {};
  for (const r of RULES) config[r.id] = { ...r.defaults };
  const raw = env.CENTRAL_CORRELATION_CONFIG;
  if (!raw) return config;
  let parsed;
  try { parsed = JSON.parse(raw); } catch (_) { logger.warn('[central-correlation] CENTRAL_CORRELATION_CONFIG is not valid JSON; using defaults'); return config; }
  if (!parsed || typeof parsed !== 'object') return config;
  for (const [id, o] of Object.entries(parsed)) {
    if (!config[id] || !o || typeof o !== 'object') { logger.warn(`[central-correlation] unknown rule ${id} ignored`); continue; }
    for (const [k, v] of Object.entries(o)) {
      if (k === 'enabled' && typeof v === 'boolean') config[id].enabled = v;
      else if (k === 'afterHours' && v && typeof v === 'object') config[id].afterHours = v;
      else if (NUM_KEYS[k] && Number.isFinite(v) && v >= NUM_KEYS[k][0] && v <= NUM_KEYS[k][1]) config[id][k] = v;
      else if (INT_KEYS[k] && Number.isInteger(v) && v >= INT_KEYS[k][0] && v <= INT_KEYS[k][1]) config[id][k] = v;
      else logger.warn(`[central-correlation] ${id}.${k} ignored (unknown or out of range)`);
    }
  }
  return config;
}

// How many events a candidate stands for (its evidence may list only a part).
const size = (c) => c.total || c.evidence.length;

// Pure: every group the rules find in one device's pool. `insufficient` counts
// candidates that did not reach "weak".
function evaluatePool(pool, config) {
  const ix = buildIndex(pool);
  const groups = [];
  let insufficient = 0;
  for (const rule of RULES) {
    const cfg = config[rule.id];
    if (!cfg || cfg.enabled === false) continue;
    const kept = [];
    const candidates = rule.evaluate(ix, cfg).sort((a, b) => size(b) - size(a));
    for (const c of candidates) {
      const ids = new Set(c.evidence.map((x) => x.event.event_id));
      // Overlapping clusters of one rule are the same finding: keep the biggest.
      // The anchor is looked up first because it usually settles the question.
      const list = [...ids];
      if (kept.some((k) => k.ids.has(c.anchor.event_id) && list.every((id) => k.ids.has(id)))) continue;
      kept.push({ ids, c });
    }
    for (const { c } of kept) {
      const g = buildGroup(rule, c, cfg);
      if (g.insufficient) insufficient += 1; else groups.push(g);
    }
  }
  return { groups, insufficient };
}

async function call(client, fn, args) {
  const { data, error } = await client.rpc(fn, args);
  if (error) throw new Error(`${fn} failed: ${error.message}`);
  return data;
}

// The events the rules may look at for one device, oldest first. The database
// returns the oldest rows of a range when it holds more than the limit, so one
// 24-hour read on a busy device would leave out the newest events: the ones
// being evaluated. This reads [recentFrom, to] in full, then walks back towards
// `from` in growing steps until `cap` events are held. The pages are small
// because the database stops a statement after a few seconds. An older range
// that fails is skipped with a warning: the recent events are still evaluated.
async function readPool(db, { endpoint, from, recentFrom, to, pageSize, maxPages, cap, logger }) {
  const rows = new Map();
  const readRange = async (lo, hi) => {
    let start = lo;
    for (let page = 0; page < maxPages; page += 1) {
      const got = await call(db, 'canonical_correlation_pool', { p_endpoint: endpoint, p_from: start, p_to: hi, p_limit: pageSize });
      if (!Array.isArray(got)) return;
      const before = rows.size;
      for (const e of got) rows.set(e.event_id, e);
      if (got.length < pageSize) return;
      const next = got[got.length - 1].event_timestamp;
      // A whole page at one instant cannot be paged by time; step past it.
      start = next === start || rows.size === before ? new Date(Date.parse(next) + 1).toISOString() : next;
    }
    logger.warn(`[central-correlation] more than ${maxPages * pageSize} events in one range on device ${endpoint}; the newest in it were not read`);
  };
  const floor = Date.parse(from);
  let hi = Date.parse(to);
  let lo = Math.max(floor, Math.min(hi, Date.parse(recentFrom)));
  let step = 60 * 60 * 1000;
  let recentRead = false;
  for (;;) {
    try {
      await readRange(new Date(lo).toISOString(), new Date(hi).toISOString()); // eslint-disable-line no-await-in-loop
    } catch (err) {
      if (!recentRead) throw err;
      logger.warn(`[central-correlation] older events not read: ${err.message}`);
      break;
    }
    recentRead = true;
    if (lo <= floor || rows.size >= cap) break;
    hi = lo;
    lo = Math.max(floor, lo - step);
    step *= 2;
  }
  return [...rows.values()].sort((a, b) => Date.parse(a.event_timestamp) - Date.parse(b.event_timestamp) || (a.event_id < b.event_id ? -1 : 1));
}

// Never throws: { evaluated, created, updated, unchanged, insufficient, error? }.
async function correlatePending(options = {}) {
  const o = { batchSize: 1000, maxBatches: 5, overlapMs: 2 * 60 * 1000, chunkHours: 12, graceSeconds: 3600, poolPage: 1000, poolMaxPages: 50, poolCap: 5000, logger: console, ...options };
  const result = { evaluated: 0, created: 0, updated: 0, unchanged: 0, insufficient: 0 };
  try {
    // Loaded lazily: requiring the default client throws without Supabase env vars.
    const db = o.client || require('../supabaseClient').supabase;
    const config = o.config || loadCorrelationConfig(process.env, o.logger);
    const enabled = RULES.filter((r) => config[r.id] && config[r.id].enabled !== false);
    const maxLookback = Math.max(0, ...enabled.map((r) => (config[r.id].lookbackSeconds || 0) + (config[r.id].scanLagSeconds || 0)));
    const maxLag = Math.max(0, ...enabled.map((r) => config[r.id].scanLagSeconds || 0));
    const maxWindow = Math.max(0, ...enabled.map((r) => config[r.id].windowSeconds || 0));

    const cur = await call(db, 'canonical_correlation_cursor', {});
    const state = Array.isArray(cur) ? cur[0] : cur;
    let afterTs = state && state.cursor_ts ? new Date(new Date(state.cursor_ts).getTime() - o.overlapMs).toISOString() : null;
    let afterId = null;
    // The overlap has its own batch budget. After a bulk load it can hold more
    // events than one run reads; if it shared the budget, every run would end
    // where the last one did and nothing new would ever be evaluated.
    let inOverlap = afterTs !== null;
    // Strictly later: a batch that ends on the cursor itself has reached nothing new.
    const passed = (f) => Date.parse(f.ts) > Date.parse(state.cursor_ts);

    for (let i = 0; i < o.maxBatches; i += 1) {
      const fresh = await call(db, 'canonical_correlation_new', { p_after_ts: afterTs, p_after_id: afterId, p_limit: o.batchSize });
      if (!Array.isArray(fresh) || fresh.length === 0) break;
      const tally = { created: 0, updated: 0, unchanged: 0, insufficient: 0 };

      const byEndpoint = new Map();
      for (const f of fresh) { if (!byEndpoint.has(f.endpoint_id)) byEndpoint.set(f.endpoint_id, []); byEndpoint.get(f.endpoint_id).push(f); }
      for (const [endpoint, list] of byEndpoint) {
        list.sort((a, b) => Date.parse(a.event_timestamp) - Date.parse(b.event_timestamp));
        // Slices keep one pool query bounded when a long backlog arrives at once.
        const slices = [];
        for (const f of list) {
          const last = slices[slices.length - 1];
          if (last && Date.parse(f.event_timestamp) - Date.parse(last[0].event_timestamp) <= o.chunkHours * 3600000) last.push(f);
          else slices.push([f]);
        }
        for (const slice of slices) {
          const from = new Date(Date.parse(slice[0].event_timestamp) - maxLookback * 1000).toISOString();
          const to = new Date(Date.parse(slice[slice.length - 1].event_timestamp) + maxWindow * 1000).toISOString();
          const recentFrom = new Date(Date.parse(slice[0].event_timestamp) - (maxWindow + maxLag) * 1000).toISOString();
          const pool = await readPool(db, { endpoint, from, recentFrom, to, pageSize: o.poolPage, maxPages: o.poolMaxPages, cap: o.poolCap, logger: o.logger });
          const newIds = new Set(slice.map((f) => f.id));
          const { groups, insufficient } = evaluatePool(pool, config);
          tally.insufficient += insufficient;
          for (const g of groups) {
            if (!g.evidence.some((x) => newIds.has(x.event_id))) continue;
            const r = await call(db, 'canonical_correlation_store', { p_group: g });
            if (r.created) tally.created += 1; else if (r.changed) tally.updated += 1; else tally.unchanged += 1;
          }
        }
      }

      const last = fresh[fresh.length - 1];
      await call(db, 'canonical_correlation_advance', {
        p_cursor_ts: last.ts, p_cursor_id: last.id, p_evaluated: fresh.length,
        p_created: tally.created, p_updated: tally.updated, p_unused: 0, p_error: null,
      });
      result.evaluated += fresh.length;
      for (const k of Object.keys(tally)) result[k] += tally[k];
      afterTs = last.ts;
      afterId = last.id;
      if (fresh.length < o.batchSize) break;
      if (inOverlap && passed(last)) inOverlap = false;
      if (inOverlap && i === o.maxBatches - 1) {
        inOverlap = false;
        afterTs = state.cursor_ts;
        afterId = state.cursor_id;
        i = -1;
      }
    }
    await call(db, 'canonical_correlation_expire', { p_grace_seconds: o.graceSeconds });
    if (result.evaluated === 0) await call(db, 'canonical_correlation_advance', { p_cursor_ts: null, p_cursor_id: null });
  } catch (err) {
    result.error = err.message;
    o.logger.error(`[central-correlation] failed: ${err.message}`);
    try {
      const db = o.client || require('../supabaseClient').supabase;
      await db.rpc('canonical_correlation_advance', { p_cursor_ts: null, p_cursor_id: null, p_error: err.message });
    } catch (_) { /* database unreachable; the next run retries */ }
  }
  return result;
}

module.exports = { correlatePending, evaluatePool, loadCorrelationConfig };
