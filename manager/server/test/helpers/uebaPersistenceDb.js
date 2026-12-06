// TEST ONLY. A stand-in for the server's supabase-js client that runs the
// calls the UEBA persistence code makes against a PGlite database with the
// real migrations applied: rpc(name, args), from(table).upsert(...) and a
// small select builder. So the engine, the stored procedure, the constraints
// and the indexes are exercised together, not mocked.
//
// `hooks` lets a test simulate trouble:
//   hooks.onRpc(name, args)    return { error: { message } } to fail that call
//   hooks.onUpsert(table, row) return { error: { message } } to fail that call
//   hooks.onSelect(table)      return { error: { message } } to fail that read
// A hook may return undefined to let the call through.

'use strict';

function toPlain(value) {
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) return value.map(toPlain);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, toPlain(v)]));
  }
  return value;
}

const IDENT = /^[a-z_][a-z0-9_]*$/;

function supabaseOverDb(db, hooks = {}) {
  const stats = { rpcCalls: 0, upserts: 0, selects: 0 };
  return {
    stats,
    async rpc(name, args) {
      stats.rpcCalls += 1;
      const injected = hooks.onRpc && hooks.onRpc(name, args);
      if (injected) return { data: null, error: injected.error };
      if (!IDENT.test(name)) throw new Error('bad function name');
      const keys = Object.keys(args);
      keys.forEach((k) => { if (!IDENT.test(k)) throw new Error('bad argument name'); });
      const sql = `select public.${name}(${keys.map((k, i) => `${k} => $${i + 1}`).join(', ')}) as result`;
      try {
        const res = await db.query(sql, keys.map((k) => args[k]));
        return { data: toPlain(res.rows[0].result), error: null };
      } catch (err) {
        // supabase-js (PostgrestError) carries the SQLSTATE as `code` too
        return { data: null, error: { message: err.message, code: err.code } };
      }
    },
    from(table) {
      if (!IDENT.test(table)) throw new Error('bad table name');
      return {
        async upsert(row, opts = {}) {
          stats.upserts += 1;
          const injected = hooks.onUpsert && hooks.onUpsert(table, row);
          if (injected) return { data: null, error: injected.error };
          if (!opts.ignoreDuplicates || !opts.onConflict) {
            return { data: null, error: { message: 'test helper only supports upsert with ignoreDuplicates' } };
          }
          const cols = Object.keys(row);
          try {
            await db.query(
              `insert into public.${table} (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')}) on conflict (${opts.onConflict}) do nothing`,
              cols.map((c) => row[c]),
            );
            return { data: null, error: null };
          } catch (err) {
            return { data: null, error: { message: err.message } };
          }
        },
        select(columns, selectOpts = {}) {
          const where = [];
          const params = [];
          let orderBy = '';
          let limit = null;
          const param = (v) => { params.push(v); return `$${params.length}`; };
          const b = {
            eq: (c, v) => (where.push(`${c} = ${param(v)}`), b),
            in: (c, v) => (where.push(`${c} = any(${param(v)})`), b),
            gt: (c, v) => (where.push(`${c} > ${param(v)}`), b),
            gte: (c, v) => (where.push(`${c} >= ${param(v)}`), b),
            lt: (c, v) => (where.push(`${c} < ${param(v)}`), b),
            lte: (c, v) => (where.push(`${c} <= ${param(v)}`), b),
            order: (c, o = {}) => { orderBy = ` order by ${c} ${o.ascending === false ? 'desc' : 'asc'}`; return b; },
            limit: (n) => { limit = n; return b; },
            then(resolve, reject) {
              stats.selects += 1;
              const injected = hooks.onSelect && hooks.onSelect(table);
              const run = injected
                ? Promise.resolve({ data: null, error: injected.error })
                : (async () => {
                    try {
                      const clause = where.length ? ` where ${where.join(' and ')}` : '';
                      const rows = await db.query(
                        `select ${columns} from public.${table}${clause}${orderBy}${limit ? ` limit ${limit}` : ''}`,
                        params,
                      );
                      const out = { data: toPlain(rows.rows), error: null };
                      if (selectOpts.count === 'exact') {
                        const total = await db.query(`select count(*)::int as n from public.${table}${clause}`, params);
                        out.count = total.rows[0].n;
                      }
                      return out;
                    } catch (err) {
                      return { data: null, error: { message: err.message } };
                    }
                  })();
              return run.then(resolve, reject);
            },
          };
          return b;
        },
      };
    },
  };
}

module.exports = { supabaseOverDb };
