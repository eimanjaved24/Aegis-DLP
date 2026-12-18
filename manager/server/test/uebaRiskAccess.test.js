'use strict';
// Database-level access (RLS and grants) for the risk tables. Synthetic data, PGlite.
const test = require('node:test');
const assert = require('node:assert');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');

// table -> a column to use in the update attempt
const TABLES = { event_risk_scores: 'score', risk_settings_versions: 'note', risk_entity_escalations: 'score', risk_entity_escalation_events: 'note' };

test('read_only sees nothing, auditor reads, nobody writes', async () => {
  const { db } = await createMigratedDb();
  try {
    const endpoint = await createEndpoint(db);
    await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level, formula_version,
      config_hash, input_hash, factors, missing) values ('usb','x',$1,now(),'scored',50,'high',2,'h','i','[]','[]')`, [endpoint]);
    await db.query("insert into public.risk_settings_versions (version, settings, event_config_hash, user_config_hash, device_config_hash) values (1,'{}','a','b','c')");
    const esc = (await db.query(`insert into public.risk_entity_escalations (entity_kind, entity_id, level, peak_level, score, config_hash, reason)
      values ('user','u','high','high',60,'c','{}') returning id`)).rows[0].id;
    await db.query("insert into public.risk_entity_escalation_events (escalation_id, event_type) values ($1,'opened')", [esc]);

    const users = {};
    for (const role of ['read_only', 'auditor']) {
      const uid = (await db.query('insert into auth.users (email) values ($1) returning id', [`${role}-risk@example.test`])).rows[0].id;
      await db.query('update public.profiles set role = $1 where id = $2', [role, uid]);
      users[role] = uid;
    }
    await db.exec("create or replace function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('test.uid', true), '')::uuid $$");
    const as = async (role, sql) => {
      await db.exec(`set test.uid = '${users[role]}'`);
      await db.exec('set role authenticated');
      try { return await db.query(sql); } finally { await db.exec('reset role'); }
    };
    for (const [t, col] of Object.entries(TABLES)) {
      assert.strictEqual((await as('read_only', `select * from public.${t}`)).rows.length, 0, `${t}: read_only must see nothing`);
      assert.ok((await as('auditor', `select * from public.${t}`)).rows.length > 0, `${t}: auditor must read`);
      for (const stmt of [`delete from public.${t}`, `update public.${t} set ${col} = ${col}`]) {
        await assert.rejects(as('auditor', stmt), /permission denied|row-level security|immutable/, `${t}: ${stmt}`);
      }
    }
    for (const fn of ["risk_escalation_apply('user','u','high',1,'c','{}', now())", `risk_escalation_act('${esc}','resolve',null,null, now())`]) {
      await assert.rejects(as('auditor', `select public.${fn}`), /permission denied/);
    }
  } finally {
    await db.close();
  }
});
