// Helpers for the UEBA baseline tests: insert normalized events straight into
// ueba_events (exact, controllable counts, including very large volumes),
// without going through the source tables. Not a *.test.js file.

let seq = 0;

// Inserts `count` events for one user on one UTC day, spread across minutes
// starting at `hour`. Returns the number inserted.
//   o: { user, day: 'YYYY-MM-DD', hour=10, count, category, type, app, loc, ext,
//        flags=[], source='file_events', identity='event' }
async function addEvents(db, o) {
  const user = o.user === undefined ? 'acme\\alice' : o.user;
  const id = `t${(seq += 1)}`;
  const res = await db.query(
    `insert into public.ueba_events
       (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id,
        application_name, file_category, file_extension, quality_flags)
     select $1, $2, $3, $4,
            ($5::date + make_interval(hours => $6::int) + make_interval(mins => (g % 50)::int, secs => (g / 50)::int)) at time zone 'UTC',
            $7, $8 || '-' || g, $9, $10, $11, $12::text[]
     from generate_series(1, $13::int) g`,
    [
      user, user === null ? 'unresolved' : (o.identity || 'event'),
      o.type || 'file.create', o.category || 'file_access',
      o.day, o.hour === undefined ? 10 : o.hour,
      o.source || 'file_events', id,
      o.app === undefined ? null : o.app,
      o.loc === undefined ? null : o.loc,
      o.ext === undefined ? null : o.ext,
      `{${(o.flags || []).join(',')}}`,
      o.count === undefined ? 1 : o.count,
    ],
  );
  return res.affectedRows;
}

// Adds the same event mix on each listed day.
//   mix: array of addEvents option objects (without user/day)
async function addDays(db, user, days, mix) {
  for (const day of days) {
    for (const m of mix) {
      // eslint-disable-next-line no-await-in-loop
      await addEvents(db, { ...m, user, day });
    }
  }
}

function daysBetween(from, to) { // inclusive, 'YYYY-MM-DD'
  const out = [];
  for (let d = new Date(`${from}T00:00:00Z`); d <= new Date(`${to}T00:00:00Z`); d = new Date(d.getTime() + 86400000)) {
    out.push(d.toISOString().slice(0, 10));
  }
  return out;
}

module.exports = { addEvents, addDays, daysBetween };
