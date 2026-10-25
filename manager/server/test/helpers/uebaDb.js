// Test harness for the UEBA foundation: a client whose .rpc() runs the real
// SQL functions of migration 0044 on a PGlite database, shaped like
// supabase-js (rows come back as { data, error }, timestamps as ISO strings,
// like PostgREST) -- so the real sync and repository code run unmodified.
// Not a *.test.js file, so the test glob doesn't run it on its own.

function jsonSafe(v) {
  if (v instanceof Date) return v.toISOString();
  if (Array.isArray(v)) return v.map(jsonSafe);
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, jsonSafe(x)]));
  return v;
}

function makeRpcClient(db) {
  return {
    async rpc(fn, args = {}) {
      const keys = Object.keys(args);
      const params = keys.map((k) => {
        const v = args[k];
        return v !== null && typeof v === 'object' ? JSON.stringify(v) : v === undefined ? null : v;
      });
      const named = keys.map((k, i) => `${k} => $${i + 1}`).join(', ');
      try {
        const res = await db.query(`select * from public.${fn}(${named})`, params);
        const rows = jsonSafe(res.rows);
        // scalar-returning functions (jsonb) come back as one column named after the function
        if (res.fields.length === 1 && res.fields[0].name === fn) return { data: rows[0][fn], error: null };
        return { data: rows, error: null };
      } catch (err) {
        return { data: null, error: { message: err.message, code: err.code || null } };
      }
    },
  };
}

// Seeds one row into each source table for a user, returns their ids.
async function seed(db, endpointId, opts = {}) {
  const user = opts.user === undefined ? 'ACME\\Alice' : opts.user;
  const at = opts.at || '2026-10-05T09:00:00Z';
  const ids = {};
  const one = async (sql, params) => (await db.query(sql, params)).rows[0].id;

  ids.file = await one(
    `insert into public.file_events (endpoint_id, event_type, file_path, file_name, extension, location_type, occurred_at, user_name)
     values ($1, 'create', 'C:\\Users\\alice\\Desktop\\secret-plan.docx', 'secret-plan.docx', 'docx', 'desktop', $2, $3) returning id`,
    [endpointId, at, user]);
  ids.print = await one(
    `insert into public.print_events (endpoint_id, outcome, document_name, printer_name, user_name, occurred_at)
     values ($1, 'blocked', 'Payroll', 'HP LaserJet', $2, $3) returning id`, [endpointId, user, at]);
  ids.browser = await one(
    `insert into public.browser_upload_events (endpoint_id, browser_process_name, browser_process_id, selected_file_path, selected_file_name, selected_file_extension, confidence, notes, occurred_at)
     values ($1, 'chrome.exe', 100, 'C:\\x\\a.xlsx', 'a.xlsx', 'xlsx', 'medium', 'n', $2) returning id`, [endpointId, at]);
  ids.pii = await one(
    `insert into public.pii_scan_events (endpoint_id, detection_type, masked_value, confidence, risk_score, file_path, file_name, extension, location_type, occurred_at)
     values ($1, 'card_number', '4111********1111', 0.9, 80, 'C:\\x\\cards.txt', 'cards.txt', 'txt', 'desktop', $2) returning id`, [endpointId, at]);
  ids.phishing = await one(
    `insert into public.phishing_url_events (endpoint_id, url, host, browser_process_name, browser_process_id, match_type, blocklist_source, notes, occurred_at)
     values ($1, 'https://evil.example/login?token=abc', 'evil.example', 'msedge.exe', 200, 'blocklist', 'urlhaus', 'n', $2) returning id`, [endpointId, at]);
  ids.clipboard = await one(
    `insert into public.clipboard_events (endpoint_id, event_type, finding_kind, content_kind, detection_type, masked_value, confidence, risk_score, user_name, occurred_at)
     values ($1, 'copy', 'pii', 'text', 'card_number', '4111********1111', 0.9, 80, $2, $3) returning id`, [endpointId, user, at]);
  ids.screen = await one(
    `insert into public.screen_text_events (endpoint_id, finding_kind, detection_type, masked_value, confidence, risk_score, foreground_process, user_name, occurred_at)
     values ($1, 'pii', 'card_number', '4111********1111', 0.9, 80, 'excel.exe', $2, $3) returning id`, [endpointId, user, at]);
  return ids;
}

module.exports = { makeRpcClient, seed };
