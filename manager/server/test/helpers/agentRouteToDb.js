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
    };
    return c;
  };
  supabase.from = (table) => {
    if (table === 'endpoint_secrets') return chain({ data: { endpoint_id: getEndpointId() }, error: null });
    if (table === 'endpoints') return chain({ data: { id: getEndpointId(), group_id: null }, error: null });
    if (tables.includes(table)) {
      return chain(null, async (rows) => {
        const cols = Object.keys(rows[0]);
        const values = rows.map((_, i) => `(${cols.map((__, j) => `$${i * cols.length + j + 1}`).join(', ')})`);
        await db.query(
          `insert into public.${table} (${cols.join(', ')}) values ${values.join(', ')}`,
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
