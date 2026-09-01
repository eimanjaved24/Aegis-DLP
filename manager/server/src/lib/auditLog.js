const { supabase } = require('./supabaseClient');
const { getClientIp } = require('./ip');

// Writes one audit_logs row via the service-role client (audit_logs has
// no anon/authenticated write policies -- see migration 0015). Never
// throws: an audit entry is a record of an action, not a critical-path
// write, so a failure is logged and reported back to the caller rather
// than bubbling up and failing the request that triggered it (e.g. an
// endpoint rename that succeeded but whose audit row couldn't be
// written).
//
// Call sites are responsible for the before/after values: pass the
// stored row (or a relevant subset) as oldValue before the write and
// newValue after it. For creates oldValue is omitted/null, for deletes
// newValue is omitted/null. action must match audit_logs' check
// constraint (migration 0015) -- see the route wiring for which actions
// each route emits.
//
// Identity (actor_id/actor_email) comes from the verified bearer token
// via req.user, never from the request body, so a caller can only ever
// record their own actions.
async function logAuditAction(req, { action, targetType, targetId = null, oldValue = null, newValue = null }) {
  const { error } = await supabase.from('audit_logs').insert({
    actor_id: req.user?.id ?? null,
    actor_email: req.user?.email ?? null,
    action,
    target_type: targetType,
    target_id: targetId || null,
    old_value: oldValue,
    new_value: newValue,
    ip_address: getClientIp(req),
  });

  if (error) {
    console.error(`[audit] failed to log ${action}:`, error.message);
    return false;
  }
  return true;
}

module.exports = { logAuditAction };
