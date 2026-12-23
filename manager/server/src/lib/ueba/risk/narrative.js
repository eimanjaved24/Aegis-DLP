// Plain-language explanation of a risk score, built from the structured
// explanation explain.js returns. Template-based and deterministic: every
// sentence is derived from stored numbers, nothing is generated or guessed,
// so the text can go into an incident review or a compliance export as is.
'use strict';

const SOURCE_NAMES = {
  pii: 'sensitive data in files', file: 'file activity', clipboard: 'clipboard activity', print: 'printing',
  usb: 'USB activity', browser_upload: 'browser uploads', phishing: 'phishing links', screenshot: 'screenshots',
  bluetooth: 'Bluetooth devices', network: 'network activity', application: 'application activity',
  session: 'session activity', webcam: 'a phone or camera in front of the screen',
};
const BONUS_NAMES = { policyViolation: 'a policy violation', criticalDevice: 'a critical device', threatIntel: 'a threat-intelligence match' };
const MISSING_NAMES = { severity: 'severity', sensitivity: 'data sensitivity', confidence: 'detection confidence',
  policyViolation: 'whether a policy was violated', criticalDevice: 'whether the device is critical', threatIntel: 'threat-intelligence matches' };

const OWNERSHIP_TEXT = {
  owner_is_main_user: (o) => `The recorded owner (${o.owner_name}) is also its main user, so ownership is well supported.`,
  owner_recorded_no_user_activity: (o) => `The recorded owner is ${o.owner_name}, but no scored activity confirms who uses it.`,
  owner_not_matched_to_main_user: (o) => `The recorded owner (${o.owner_name}) could not be matched to its main user (${o.main_user}); check who uses it.`,
  inferred_from_activity: (o) => `No owner is recorded; ${o.main_user} caused ${Math.round(o.main_user_share * 100)}% of the attributed activity and is probably the owner.`,
  too_little_or_shared_activity: () => 'No owner is recorded, and the activity is too little or too shared to infer one.',
  no_owner_and_no_user: () => 'No owner is recorded and no scored activity is tied to a user.',
};

const sourceName = (s) => SOURCE_NAMES[s] || String(s).replaceAll('_', ' ');
const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const listText = (items) => (items.length <= 1 ? items.join('')
  : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`);
const day = (iso) => new Date(iso).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';

// One factor of an event score, as words.
function factorText(f) {
  const [kind, value] = String(f.factor).split(':');
  if (kind === 'severity') return `${value} severity (${f.value} points)`;
  if (kind === 'source_score') return `the module's own score of ${f.value}`;
  if (kind === 'source') return `weight ×${f.multiplier} for ${sourceName(value)}`;
  if (kind === 'sensitivity') return `${value} data ×${f.multiplier}`;
  if (kind === 'confidence') return value === 'unknown' ? `unknown confidence ×${f.multiplier}` : `${value} confidence ×${f.multiplier}`;
  if (BONUS_NAMES[kind]) return `+${f.value} for ${BONUS_NAMES[kind]}`;
  return f.multiplier !== undefined ? `${kind} ×${f.multiplier}` : `${kind} +${f.value}`;
}

// "A print event on ... scored 72: high severity (65 points), weight ×1 for
// printing, confirmed confidence ×1, +10 for a policy violation."
function eventSentence(e, { lead = 'The strongest single event' } = {}) {
  if (e.score === null || e.score === undefined) {
    return `${lead} (${sourceName(e.source)}, ${day(e.occurred_at)}) could not be scored: ${listText((e.missing || []).map((m) => MISSING_NAMES[m] || m))} unknown.`;
  }
  const parts = (e.factors || []).map(factorText);
  let s = `${lead} was ${sourceName(e.source)} on ${day(e.occurred_at)}, scored ${e.score}${parts.length ? `: ${parts.join(', ')}` : ''}.`;
  if (Number.isFinite(e.weighted) && e.weighted < e.score) s += ` Because it is older, it now counts as ${e.weighted}.`;
  return s;
}

function missingSentence(events) {
  const missing = new Set();
  for (const e of events) for (const m of e.missing || []) if (MISSING_NAMES[m] && !BONUS_NAMES[m]) missing.add(m);
  if (!missing.size) return null;
  return `Some inputs were not reported by the agent (${listText([...missing].map((m) => MISSING_NAMES[m]))}); neutral values were used, so the score may move once they are known.`;
}

const SUBJECT = { users: (x) => `User ${x.current.user_id}`, devices: () => 'This device', sessions: (x) => `This session${x.current.user_name ? ` (${x.current.user_name})` : ''}` };

// x: the object explainRisk returns. Returns { headline, points }.
function riskNarrative(x) {
  const c = x.current;
  const subject = SUBJECT[x.kind](x);
  if (c.score === null || c.status === 'insufficient_data') {
    return { headline: `${subject} has no risk score yet: there is not enough scored activity in the window.`, points: [] };
  }
  let headline = `${subject} is at ${c.level} risk with a score of ${c.score}`;
  if (x.change !== null && x.change !== undefined) {
    headline += x.change === 0 ? ', unchanged from 24 hours ago' : `, ${x.change > 0 ? 'up' : 'down'} ${Math.abs(x.change)} from ${x.previous_score} 24 hours ago`;
  }
  headline += '.';

  const points = [];
  if (x.kind === 'users') {
    const behaviour = c.behaviour_score;
    const events = c.event_part;
    if (behaviour !== null && behaviour !== undefined && events !== null && events !== undefined) {
      points.push(behaviour >= events
        ? `Most of the score comes from unusual behaviour (${behaviour}); security events add to it (${Math.round(events)}).`
        : `Most of the score comes from security events (${Math.round(events)}); unusual behaviour adds to it (${behaviour}).`);
    } else if (behaviour !== null && behaviour !== undefined) {
      points.push(`The score comes from unusual behaviour only (${behaviour}); no scored security events in the window.`);
    } else if (events !== null && events !== undefined) {
      points.push(`The score comes from security events only; there is no behaviour score yet (the baseline is still learning or data is missing).`);
    }
    if (x.behaviour && x.behaviour.classified) {
      points.push(`Behaviour: ${plural(x.behaviour.flagged, 'observation')} of ${x.behaviour.classified} stood out from this user's own baseline.`);
    }
  }

  const sources = (c.sources || []).slice(0, 3);
  if (sources.length) {
    const [first, ...others] = sources;
    let s = `The largest contributor is ${sourceName(first.source)} (${plural(first.activities, 'event')}, worth ${Math.round(first.value)})`;
    if (others.length) s += `, followed by ${listText(others.map((o) => `${sourceName(o.source)} (${Math.round(o.value)})`))}`;
    points.push(`${s}. Repeated events from one source raise its value; each further source adds a smaller share.`);
  }

  for (const i of (x.incidents || []).slice(0, 3)) {
    points.push(`${i.status === 'investigating' ? 'An incident under investigation' : 'An open incident'} links ${plural(i.events, 'scored event')} (${i.severity} severity, ${i.strength} correlation). ${i.counted
      ? 'Those events count once, through the incident.' : 'Counting the events one by one gives the higher score, so the incident adds nothing.'}`);
  }

  if (x.events && x.events.length) points.push(eventSentence(x.events[0]));
  const missing = missingSentence(x.events || []);
  if (missing) points.push(missing);

  if (x.kind === 'devices' && c.criticality) {
    points.push(c.criticality_multiplier > 1
      ? `An administrator marked this device as ${c.criticality} importance, which ${c.score > c.base_score ? `raises the score from ${c.base_score} to ${c.score}` : 'does not change this score'} (×${c.criticality_multiplier}${x.incidents?.some((i) => i.counted) ? ' on single events only; the incident severity already includes it' : ''}).`
      : `An administrator marked this device as ${c.criticality} importance, which does not change the score.`);
  }
  if (x.kind === 'devices' && c.ownership) points.push(OWNERSHIP_TEXT[c.ownership.reason](c.ownership));

  if (x.kind === 'devices' && Array.isArray(c.attributed_users)) {
    points.push(c.attributed_users.length
      ? `Activity on this device is attributed to ${listText(c.attributed_users)}.`
      : 'None of the scored activity on this device is tied to a signed-in user.');
  }

  const enf = x.enforcement;
  if (enf && enf.enabled && (x.kind === 'devices' || (x.kind === 'users' && enf.includeUsers))) {
    const actions = [enf.lockWorkstation && 'lock the workstation', enf.disableClipboard && `block pasting for ${enf.clipboardMinutes} minutes`].filter(Boolean);
    points.push(c.score >= enf.threshold
      ? `The score is at or above the automatic enforcement threshold (${enf.threshold})${actions.length ? `, so Aegis-DLP will ${listText(actions)} on the affected endpoint` : ''}.`
      : `Automatic enforcement starts at ${enf.threshold}; this score is ${enf.threshold - c.score} below it.`);
  }
  return { headline, points };
}

// For one event's stored score records (getEventRisk).
function eventNarrative(source, records) {
  if (!records || !records.length) return { headline: 'No stored score for this event.', points: [] };
  const latest = records[0];
  const points = [eventSentence({ ...latest, source }, { lead: 'This event' })];
  const missing = missingSentence([latest]);
  if (missing) points.push(missing);
  if (records.length > 1) points.push(`It was scored ${records.length} times as formulas or settings changed; the newest score is shown.`);
  const headline = latest.score === null
    ? `This ${sourceName(source)} event could not be scored.`
    : `This ${sourceName(source)} event scored ${latest.score} (${latest.level}).`;
  return { headline, points };
}

module.exports = { riskNarrative, eventNarrative, factorText };
