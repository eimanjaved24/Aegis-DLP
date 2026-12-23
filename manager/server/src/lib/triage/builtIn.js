// Answers without AI: recognises what a question is about and picks one lookup.
// It understands a limited set of questions and says so when it does not.

const SOURCES = [
  ['phishing_email', /phishing (e-?)?mails?/], ['phishing_url', /phishing/], ['usb', /\busb\b|pen ?drive|flash drive/], ['bluetooth', /bluetooth/], ['printing', /\bprint/],
  ['clipboard', /clipboard|\bpast(e|ed|ing)\b/], ['browser_upload', /\bupload/], ['pii_discovery', /\bpii\b|sensitive data|personal data/], ['screenshot', /screen ?shot/],
  ['screen_text', /screen text/], ['webcam', /webcam|camera/], ['network', /\bnetwork/], ['correlation', /correlat/], ['file_copy', /file cop(y|ies)/], ['email_dlp', /\be-?mails?\b/],
];
const STATUSES = [['false_positive', /false positives?/], ['resolved', /\bresolved|\bclosed/], ['investigating', /investigat/], ['open', /\bopen\b/]];
const AREAS = [['policy', /polic/], ['user', /\broles?\b/], ['endpoint', /renam|\bdevices?\b|endpoint/], ['group', /\bgroups?\b/], ['enrollment_code', /enrol/], ['incident', /incident/], ['alert', /\balert/]];
const AUDIT = /\baudit|\bwho\b.*\b(chang|creat|delet|remov|renam|resolv|clos|acknowledg|edit|updat|disabl|enabl|made|did|generat)|\b(changes|changed|edited|deleted|modified)\b/;
const FIRST = /\bfirst\b|priorit|urgent|important|\btriage\b|\bnext\b|attention|\bworst\b|most (serious|severe|critical)/;
const MORE = /\bwhy\b|explain|\bdetails?\b|what happened|tell me more|more about|\bit\b|this incident/;

const pick = (table, q) => table.find(([, re]) => re.test(q))?.[0];

function daysIn(q) {
  const m = /(\d{1,3})\s*(hour|day|week|month)/.exec(q);
  if (m) return Math.min(90, Math.max(1, Math.ceil(Number(m[1]) * { hour: 1 / 24, day: 1, week: 7, month: 30 }[m[2]])));
  if (/\btoday\b|24 ?h/.test(q)) return 1;
  if (/yesterday/.test(q)) return 2;
  if (/\bmonth\b/.test(q)) return 30;
  return undefined;
}

// question: with stand-ins. mentions: what aliases.mask found in it.
// last: the incident talked about most recently, if any. -> [lookup, input] or null.
function choose(question, mentions, last) {
  const q = question.toLowerCase(); const days = daysIn(q);
  const of = (kind) => mentions.find((m) => m.kind === kind)?.token;
  const inc = /\binc[- ]?(\d+)\b/.exec(q);
  if (inc) return ['explain_incident', { incident: `INC-${inc[1]}` }];
  const source = pick(SOURCES, q); const status = pick(STATUSES, q); const device = of('device');
  if (AUDIT.test(q) || (of('admin') && !of('user'))) return ['search_audit_log', { area: pick(AREAS, q), actor: of('admin'), days }];
  if (device && (source || status || /incident/.test(q))) return ['list_incidents', { device, source, status, days }];
  if (device) return ['device_summary', { device }];
  if (of('user')) return ['person_summary', { user: of('user') }];
  if (last && /\bfirst one\b/.test(q)) return ['explain_incident', { incident: last }];
  if (last && MORE.test(q) && !FIRST.test(q) && !source) return ['explain_incident', { incident: last }];
  if (FIRST.test(q)) return ['triage_queue', { source }];
  if (/how many|overview|summar|situation|how are (we|things)|\bstatus\b/.test(q) && !source && !status) return ['overview', {}];
  if (/\balerts?\b/.test(q)) return ['list_alerts', { severity: pick([['critical', /critical/], ['warning', /warning/]], q), days, unacknowledged: !/\ball\b/.test(q) }];
  if (source || status || /incidents?\b/.test(q)) return ['list_incidents', { source, status, days }];
  return null;
}

const HELP = {
  title: 'I did not understand that question',
  lines: ['What should I look at first?', 'Explain INC-1', 'Show USB incidents of the last 3 days', 'Who changed a policy this week?', 'Which critical alerts are not acknowledged?',
    'Tell me about a device or a person, by name'],
};
const SUGGEST = {
  triage_queue: ['Explain the first one', 'Who changed a policy this week?'],
  explain_incident: ['What should I look at first?', 'Show open incidents of the last 7 days'],
  default: ['What should I look at first?', 'Give me an overview'],
};

module.exports = { choose, HELP, SUGGEST };
