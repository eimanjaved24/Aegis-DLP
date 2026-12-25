// TEST ONLY. A small stand-in for the server's supabase-js client that runs
// every call as real SQL on a PGlite database with the migrations applied:
// from(table).select / insert / upsert / update / delete with eq / in / lt /
// lte / gt / gte / is(null) / contains (arrays) / order / limit / range and maybeSingle / single, plus
// rpc(name, args). Embedded relations in a select ("endpoints(hostname)")
// are ignored (the base row is returned); { count: 'exact' } returns the
// number of rows that match, whatever the page. Errors carry the PostgreSQL
// SQLSTATE in `code`, as PostgREST does. Enough for routes that write through
// supabase-js (routes/policies.js); not a general PostgREST emulation.

const ident = (s) => {
  if (!/^[a-z_][a-z0-9_]*$/.test(s)) throw new Error(`postgrestOverDb: bad identifier ${s}`);
  return s;
};

function columnsSql(columns) {
  // Drop embedded relations such as ", endpoints(hostname, display_name)".
  columns = (columns || '*').replace(/,?\s*(?:[a-z_]+:)?[a-z_]+\([^)]*\)/g, '').trim() || '*';
  if (!columns || columns.trim() === '*') return '*';
  return columns.split(',').map((c) => ident(c.trim())).join(', ');
}

function postgrestOverDb(db) {
  const run = async (sql, params) => {
    try {
      const r = await db.query(sql, params);
      return { rows: r.rows, error: null };
    } catch (err) {
      return { rows: null, error: { message: err.message, code: err.code } };
    }
  };

  function builder(table) {
    const state = { op: 'select', columns: '*', where: [], params: [], order: '', limit: '', values: null, returning: null, conflict: '', count: false };
    const p = (v) => {
      state.params.push(v);
      return `$${state.params.length}`;
    };
    const b = {
      select(columns = '*', opts = {}) {
        if (state.op === 'select') state.columns = columns;
        else state.returning = columns;
        if (opts.count) state.count = true;
        return b;
      },
      upsert(values, opts = {}) {
        state.op = 'insert';
        state.values = Array.isArray(values) ? values : [values];
        const keys = (opts.onConflict || 'id').split(',').map((c) => ident(c.trim()));
        const target = keys.join(', ');
        state.conflict = opts.ignoreDuplicates ? ` on conflict (${target}) do nothing` : ` on conflict (${target}) do update set ${
          Object.keys(state.values[0]).filter((c) => !keys.includes(c)).map((c) => `${ident(c)} = excluded.${ident(c)}`).join(', ')}`;
        return b;
      },
      lt(c, v) { state.where.push(`${ident(c)} < ${p(v)}`); return b; },
      lte(c, v) { state.where.push(`${ident(c)} <= ${p(v)}`); return b; },
      gt(c, v) { state.where.push(`${ident(c)} > ${p(v)}`); return b; },
      gte(c, v) { state.where.push(`${ident(c)} >= ${p(v)}`); return b; },
      range(from, to) { state.limit = ` limit ${Number(to) - Number(from) + 1} offset ${Number(from)}`; return b; },
      insert(values) { state.op = 'insert'; state.values = Array.isArray(values) ? values : [values]; return b; },
      update(values) { state.op = 'update'; state.values = values; return b; },
      delete() { state.op = 'delete'; return b; },
      eq(c, v) { state.where.push(`${ident(c)} = ${p(v)}`); return b; },
      is(c, v) {
        if (v !== null) throw new Error('postgrestOverDb: is() supports null only');
        state.where.push(`${ident(c)} is null`);
        return b;
      },
      in(c, v) { state.where.push(`${ident(c)} = any(${p(v)})`); return b; },
      contains(c, v) { state.where.push(`${ident(c)} @> ${p(v)}`); return b; }, // array columns
      order(c, o = {}) {
        const nulls = o.nullsFirst === false ? ' nulls last' : '';
        state.order += `${state.order ? ',' : ' order by'} ${ident(c)} ${o.ascending === false ? 'desc' : 'asc'}${nulls}`;
        return b;
      },
      or(expr) { // "col.ilike.value,col.eq.value"
        state.where.push(`(${expr.split(',').map((x) => {
          const [, c, op, v] = /^([a-z_]+)\.(ilike|eq)\.(.*)$/s.exec(x);
          return `${ident(c)} ${op === 'eq' ? '=' : 'ilike'} ${p(v)}`;
        }).join(' or ')})`);
        return b;
      },
      limit(n) { state.limit = ` limit ${Number(n)}`; return b; },
      async maybeSingle() { const r = await exec(); return r.error ? r : { data: r.data[0] ?? null, error: null }; },
      async single() {
        const r = await exec();
        if (r.error) return r;
        return r.data.length === 1 ? { data: r.data[0], error: null } : { data: null, error: { message: 'expected one row', code: 'PGRST116' } };
      },
      then(resolve, reject) { return exec().then(resolve, reject); },
    };

    async function exec() {
      const where = state.where.length ? ` where ${state.where.join(' and ')}` : '';
      const ret = state.returning ? ` returning ${columnsSql(state.returning)}` : '';
      let sql;
      if (state.op === 'select') {
        sql = `select ${columnsSql(state.columns)} from public.${ident(table)}${where}${state.order}${state.limit}`;
      } else if (state.op === 'insert') {
        const cols = Object.keys(state.values[0]).map(ident);
        const rows = state.values.map((row) => `(${cols.map((c) => p(row[c] === undefined ? null : row[c])).join(', ')})`);
        sql = `insert into public.${ident(table)} (${cols.join(', ')}) values ${rows.join(', ')}${state.conflict}${ret}`;
      } else if (state.op === 'update') {
        const sets = Object.entries(state.values).map(([c, v]) => `${ident(c)} = ${p(v)}`);
        sql = `update public.${ident(table)} set ${sets.join(', ')}${where}${ret}`;
      } else {
        sql = `delete from public.${ident(table)}${where}${ret}`;
      }
      const r = await run(sql, state.params);
      if (r.error) return { data: null, error: r.error };
      if (!state.count) return { data: r.rows, error: null };
      const total = await run(`select count(*)::int as n from public.${ident(table)}${where}`, state.params);
      return total.error ? { data: null, error: total.error } : { data: r.rows, error: null, count: total.rows[0].n };
    }
    return b;
  }

  return {
    from: (table) => builder(table),
    async rpc(name, args = {}) {
      const keys = Object.keys(args);
      const sql = `select public.${ident(name)}(${keys.map((k, i) => `${ident(k)} => $${i + 1}`).join(', ')}) as result`;
      const r = await run(sql, keys.map((k) => args[k]));
      return r.error ? { data: null, error: r.error } : { data: r.rows[0].result, error: null };
    },
  };
}

module.exports = { postgrestOverDb };
