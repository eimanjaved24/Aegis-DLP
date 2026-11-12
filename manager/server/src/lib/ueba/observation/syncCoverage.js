// Has the event stream (ueba_events) caught up to an instant?
//
// ueba_events is filled by a pull-based sync that walks each source table by
// its ingest time. "No events for this user today" only means "zero activity"
// when everything that reached the manager by then has been synced; otherwise
// it can simply mean the sync is behind, failing, switched off, or was
// enabled after that day. This module answers that from the sync cursors
// (ueba_sync_status) and by asking each source for its next unsynced row
// (ueba_source_batch, limit 1), using existing database functions only.
//
// -> { ok: true } | { ok: false, reason, source? }

const { SOURCES } = require('../constants');

const DAY_MS = 86400000;

async function getSyncCoverage(client, { through, dayStart, backfillDays = 30 } = {}) {
  if (!(through instanceof Date) || Number.isNaN(through.getTime())) throw new TypeError('through must be a valid Date');
  const status = await client.rpc('ueba_sync_status', {});
  if (status.error) throw new Error(`sync status: ${status.error.message}`);
  const rows = Array.isArray(status.data) ? status.data : [];
  const bySource = new Map(rows.map((r) => [r.source, r]));

  for (const source of SOURCES) {
    const st = bySource.get(source);
    if (!st) return { ok: false, reason: 'sync_never_ran', source };
    if (st.has_error) return { ok: false, reason: 'sync_error', source };
    // The first run reads backfillDays behind itself; older days of this
    // source were never synced.
    if (dayStart instanceof Date
        && dayStart.getTime() < new Date(st.enabled_at).getTime() - backfillDays * DAY_MS) {
      return { ok: false, reason: 'before_sync_coverage', source };
    }
    // eslint-disable-next-line no-await-in-loop
    const next = await client.rpc('ueba_source_batch', {
      p_source: source,
      p_after_ts: st.cursor_ts || null,
      p_after_id: st.cursor_id || null,
      p_limit: 1,
      p_skip_existing: true,
    });
    if (next.error) throw new Error(`sync backlog (${source}): ${next.error.message}`);
    const first = Array.isArray(next.data) ? next.data[0] : null;
    if (first && new Date(first.ingest_ts).getTime() < through.getTime()) {
      return { ok: false, reason: 'sync_behind', source };
    }
  }
  return { ok: true };
}

module.exports = { getSyncCoverage };
