// Points the agents router's supabase client at a PGlite database for one
// test: agent authentication succeeds for `getEndpointId()`, and the insert
// the route builds for any of `tables` is executed for real, as one
// multi-row INSERT (the shape of an ingested batch). Returns a restore
// function. For tests that need the route and the real schema together.
function routeFileEventsToDb(supabase, db, getEndpointId, tables = ['file_events']) {
  const original = supabase.from;
  const chain = (result, onInsert) => {
    const c = {
      select: () => c,
      eq: () => c,
      maybeSingle: () => Promise.resolve(result),
      insert: async (rows) => {
        try {
          await onInsert(rows);
          return { data: null, error: null };
        } catch (err) {
          return { data: null, error: { message: err.message } };
        }
      },
      // upsert(rows, { onConflict, ignoreDuplicates: true }) is what
      // PostgREST runs as INSERT ... ON CONFLICT (onConflict) DO NOTHING.
      upsert: async (rows, opts = {}) => {
        if (!opts.ignoreDuplicates || !opts.onConflict) {
          return { data: null, error: { message: 'test helper only supports upsert with ignoreDuplicates' } };
        }
        try {
          await onInsert(rows, `on conflict (${opts.onConflict}) do nothing`);
          return { data: null, error: null };
        } catch (err) {
          return { data: null, error: { message: err.message } };
        }
      },
    };
    return c;
  };
  supabase.from = (table) => {
    if (table === 'endpoint_secrets') return chain({ data: { endpoint_id: getEndpointId() }, error: null });
    if (table === 'endpoints') return chain({ data: { id: getEndpointId(), group_id: null }, error: null });
    // select('id').in('id', ids): which referenced policies exist.
    if (table === 'policies') {
      return {
        select: () => ({
          in: async (col, ids) => {
            const { rows } = await db.query(`select ${col} from public.policies where ${col} = any($1::uuid[])`, [ids]);
            return { data: rows, error: null };
          },
        }),
      };
    }
    if (tables.includes(table)) {
      return chain(null, async (rows, conflictClause = '') => {
        const cols = Object.keys(rows[0]);
        const values = rows.map((_, i) => `(${cols.map((__, j) => `$${i * cols.length + j + 1}`).join(', ')})`);
        await db.query(
          `insert into public.${table} (${cols.join(', ')}) values ${values.join(', ')} ${conflictClause}`,
          rows.flatMap((r) => cols.map((k) => r[k])),
        );
      });
    }
    throw new Error(`unexpected supabase.from("${table}") call`);
  };
  return () => {
    supabase.from = original;
  };
}

module.exports = { routeFileEventsToDb };
