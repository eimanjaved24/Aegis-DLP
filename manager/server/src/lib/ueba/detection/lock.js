// UEBA daily pipeline, Round 3: lease lock around a background job.
//
// Thin wrappers over the SQL functions of migration 0051. A lease has an owner
// and an expiry, so a crashed holder can never keep a job locked: its lease
// simply runs out. Every function returns a plain result and never throws for
// database conditions (a lock problem must not crash the manager).

'use strict';

async function call(client, name, args) {
  try {
    const { data, error } = await client.rpc(name, args);
    if (error) return { ok: false, error: error.message };
    return { ok: true, value: data === true };
  } catch (err) {
    return { ok: false, error: err && err.message };
  }
}

// -> { acquired: boolean, error?: string }  (error: the database could not say)
async function acquireLock(client, job, owner, ttlSeconds, now) {
  const args = { p_job: job, p_owner: owner, p_ttl_seconds: ttlSeconds };
  if (now) args.p_now = now.toISOString();
  const r = await call(client, 'ueba_job_lock_acquire', args);
  return r.ok ? { acquired: r.value } : { acquired: false, error: r.error };
}

// -> { renewed: boolean, error?: string }. renewed false without error: the
// lease was lost (expired and taken by another worker).
async function renewLock(client, job, owner, ttlSeconds, now) {
  const args = { p_job: job, p_owner: owner, p_ttl_seconds: ttlSeconds };
  if (now) args.p_now = now.toISOString();
  const r = await call(client, 'ueba_job_lock_renew', args);
  return r.ok ? { renewed: r.value } : { renewed: false, error: r.error };
}

// Best effort: a lease that cannot be released expires on its own.
async function releaseLock(client, job, owner) {
  const r = await call(client, 'ueba_job_lock_release', { p_job: job, p_owner: owner });
  return r.ok ? { released: r.value } : { released: false, error: r.error };
}

module.exports = { acquireLock, renewLock, releaseLock };