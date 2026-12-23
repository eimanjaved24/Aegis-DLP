// The print spooler reports a job owner without a domain ("Affaf"); every other
// source reports "COMPUTER\Affaf" or "DOMAIN\Affaf". Without this, one person is
// two users in UEBA and risk scoring.
//   * The name is only completed, never chosen: the account part must be equal.
//   * Exactly one known account of that device must match; otherwise the name
//     stays as reported. So does a job sent from another computer, or one from
//     an old agent that does not say where it came from.
//   * user_context.user_name keeps what the spooler reported.
'use strict';

const DAYS = 30;
const bare = (v) => typeof v === 'string' && v.trim() !== '' && !/[\\@]/.test(v);
const canComplete = (r) => bare(r.user_name) && !!r.user_context && r.user_context.session_attribution !== 'remote_submission';

// known: "DOMAIN\user" names seen on the device. Returns the full name or null.
function fullName(reported, known) {
  const wanted = reported.trim().toLowerCase();
  const found = new Map();
  for (const name of known) {
    const parts = typeof name === 'string' ? name.trim().split('\\') : [];
    if (parts.length === 2 && parts[0] && parts[1].toLowerCase() === wanted) found.set(name.trim().toLowerCase(), name.trim());
  }
  return found.size === 1 ? [...found.values()][0] : null;
}

// Never throws and never blocks ingestion: on a read error the names stay as reported.
async function completePrintUsers(client, endpointId, rows, now = new Date()) {
  if (!rows.some(canComplete)) return rows;
  try {
    const from = new Date(now.getTime() - DAYS * 86400000).toISOString();
    const [device, sessions] = await Promise.all([
      client.from('endpoints').select('logged_in_user').eq('id', endpointId).limit(1),
      client.from('user_sessions').select('user_name').eq('endpoint_id', endpointId).gte('last_event_at', from)
        .order('last_event_at', { ascending: false }).limit(200),
    ]);
    const error = device.error || sessions.error;
    if (error) throw new Error(error.message);
    const known = [...device.data.map((d) => d.logged_in_user), ...sessions.data.map((s) => s.user_name)];
    return rows.map((r) => (canComplete(r) ? { ...r, user_name: fullName(r.user_name, known) || r.user_name } : r));
  } catch (err) {
    console.error('[print-events] user names not completed:', err.message);
    return rows;
  }
}

module.exports = { completePrintUsers, fullName };
