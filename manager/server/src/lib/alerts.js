const { supabase } = require('./supabaseClient');

// Inserts one alert row via the service-role client (alerts has no
// anon/authenticated write policies -- see migration 0013). Never throws:
// an alert is a notification channel, not a critical-path write, so a
// failure is logged and reported back to the caller rather than bubbling
// up and failing the request that triggered it (e.g. a policy create that
// succeeded but whose "policy changed" alert couldn't be written).
//
// type/severity must match alerts' check constraints (migration 0013):
// type in ('incident_created', 'agent_offline', 'policy_changed'),
// severity in ('info', 'warning', 'critical'). incidentId is null for
// alerts that aren't tied to an incident.
//
// The live type list is longer than 0013's (0019 added
// 'uninstall_token_generated' and 'tamper_attempt'; 0053 added
// 'ueba_behavioral_alert'). 'ueba_behavioral_alert' rows are NOT written
// here: the database function ueba_alert_upsert (0053/0054) writes them in
// the same transaction as the person-level UEBA alert, with a message that
// names no person, behaviour or score, because every signed-in role --
// read_only included -- can read public.alerts.
async function createAlert({ incidentId = null, type, message, severity }) {
  const { error } = await supabase.from('alerts').insert({
    incident_id: incidentId,
    type,
    message,
    severity,
  });

  if (error) {
    console.error(`[alerts] failed to create ${type} alert:`, error.message);
    return false;
  }
  return true;
}

module.exports = { createAlert };
