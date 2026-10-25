// A fresh in-memory PostgreSQL (PGlite) with every migration in
// manager/supabase/migrations applied in order -- the real schema,
// constraints and triggers, not a simplified copy. For tests that need to
// exercise database behavior (e.g. test/fileEventsCopyDetection.test.js).
// Nothing here touches a real or shared database.
//
// Not a *.test.js file, so the test glob doesn't run it on its own.
const fs = require('node:fs');
const path = require('node:path');
const { PGlite } = require('@electric-sql/pglite');
const { pgcrypto } = require('@electric-sql/pglite/contrib/pgcrypto');

const MIGRATIONS_DIR = path.join(__dirname, '..', '..', '..', 'supabase', 'migrations');

// What a Supabase project provides before any migration runs, and the
// migrations reference but never create: the API roles, the auth schema
// (auth.users and the auth.uid()/jwt()/role() helpers RLS policies call),
// the realtime publication, and Supabase's default grants to anon and
// authenticated on new public tables (which later migrations revoke --
// keeping it means those REVOKEs are exercised too). Minimal stand-ins,
// only so the real migrations apply unmodified.
const SUPABASE_BASELINE = `
  create role anon; create role authenticated; create role service_role;
  create schema auth;
  create publication supabase_realtime;
  grant usage on schema public to anon, authenticated;
  alter default privileges in schema public grant all on tables to anon, authenticated;
  create table auth.users (id uuid primary key default gen_random_uuid(), email text, raw_user_meta_data jsonb, created_at timestamptz default now());
  create function auth.uid() returns uuid language sql stable as 'select null::uuid';
  create function auth.jwt() returns jsonb language sql stable as 'select null::jsonb';
  create function auth.role() returns text language sql stable as 'select null::text';
`;

function migrationFiles() {
  return fs.readdirSync(MIGRATIONS_DIR).filter((f) => /^\d{4}_.*\.sql$/.test(f)).sort();
}

// Returns { db, applied }. Throws, naming the file, if any migration fails.
// `include` (optional) picks which migration files to apply, e.g. to build a
// database that is one migration behind for an upgrade-path test.
async function createMigratedDb(include = () => true) {
  const db = new PGlite({ extensions: { pgcrypto } });
  await db.exec(SUPABASE_BASELINE);
  const applied = [];
  for (const file of migrationFiles().filter(include)) {
    try {
      await db.exec(fs.readFileSync(path.join(MIGRATIONS_DIR, file), 'utf8'));
    } catch (err) {
      await db.close();
      throw new Error(`migration ${file} failed: ${err.message}`);
    }
    applied.push(file);
  }
  return { db, applied };
}

// Inserts an endpoints row, filling whatever NOT NULL columns without a
// default the current schema has, so tests don't hard-code that table's
// shape. Returns its id.
async function createEndpoint(db) {
  const cols = (await db.query(
    `select column_name, data_type from information_schema.columns
     where table_schema = 'public' and table_name = 'endpoints' and is_nullable = 'NO' and column_default is null`,
  )).rows;
  const values = cols.map((c) => (c.data_type === 'uuid' ? 'gen_random_uuid()' : `'test'`));
  return (await db.query(
    `insert into public.endpoints (${cols.map((c) => c.column_name).join(', ')}) values (${values.join(', ')}) returning id`,
  )).rows[0].id;
}

module.exports = { createMigratedDb, createEndpoint, migrationFiles };
