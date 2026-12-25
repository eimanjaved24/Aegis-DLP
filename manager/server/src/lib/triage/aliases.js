// Stand-ins for names. Inside the assistant a device is DEVICE-1, a person
// USER-1, a console account ADMIN-1, a policy POLICY-1 and an incident INC-1.
// The AI layer only ever sees the stand-ins; the server puts the real names
// back before an answer is shown. One set per conversation, so a stand-in
// keeps its meaning in follow-up questions.

const TOKEN = /\b(USER|DEVICE|ADMIN|POLICY|INC)-(\d+)\b/g;
const PATHS = /(?:\b[a-z]:\\|\\\\)[^\s"'<>|]+/gi;
const ADDRESSES = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;
const EMAILS = /[^\s"'<>()]+@[^\s"'<>()]+\.[a-z]{2,}/gi;
const ACCOUNTS = /[\p{L}\p{N}_.-]+\\[\p{L}\p{N}_.$-]+/gu;
const FILES_AND_HOSTS = /(?<![\p{L}\p{N}])[\p{L}\p{N}_-]+(?:\.[\p{L}\p{N}_-]+)*\.\p{L}[\p{L}\p{N}]{1,9}(?![\p{L}\p{N}])/gu;
// Too general to be read as a name when they stand alone.
const ORDINARY = new Set(['admin', 'administrator', 'user', 'users', 'test', 'system', 'guest', 'device', 'devices', 'computer', 'laptop', 'desktop', 'server',
  'policy', 'policies', 'default', 'incident', 'incidents', 'alert', 'alerts', 'usb', 'bluetooth', 'printer', 'printing', 'clipboard', 'network', 'webcam',
  'screenshot', 'phishing', 'email', 'open', 'the', 'all', 'today', 'who', 'what', 'why', 'info', 'support', 'security']);
const WORDCHAR = /[\p{L}\p{N}_]/u;

const bare = (name) => name.split('\\').pop().split('@')[0];

// All places where `name` stands on its own in `text` (case-insensitive).
function occurrences(text, name) {
  const at = []; const hay = text.toLowerCase(); const needle = name.toLowerCase();
  if (hay.length !== text.length) return at; // a few letters change length in lower case
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    if (!WORDCHAR.test(text[i - 1] || ' ') && !WORDCHAR.test(text[i + needle.length] || ' ')) at.push(i);
  }
  return at;
}

function createAliases() {
  const byKey = new Map(); const byToken = new Map(); const counts = {};

  function token(kind, key, value) {
    const k = `${kind}|${String(key).toLowerCase()}`;
    let t = byKey.get(k);
    if (!t) {
      counts[kind] = (counts[kind] || 0) + 1;
      t = `${kind}-${counts[kind]}`;
      byKey.set(k, t);
    }
    byToken.set(t, value);
    return t;
  }
  const deviceName = (d) => d.display_name || d.hostname || 'unknown device';
  const api = {
    device: (d) => token('DEVICE', d.id, { id: d.id, name: deviceName(d) }),
    user: (name) => token('USER', name, { name }),
    admin: (email) => token('ADMIN', email, { name: email }),
    policy: (name) => token('POLICY', name, { name }),
    incident: (row) => token('INC', row.id, { row }),
    // The row comes from an old record: do not replace what is known already.
    pastIncident: (row) => byKey.get(`INC|${row.id.toLowerCase()}`) || api.incident(row),
    get: (t) => byToken.get(String(t || '').toUpperCase()) || null,

    // Text with stand-ins -> text with real names. INC labels stay: the console links them.
    unmask: (text) => text.replace(TOKEN, (t, kind) => (kind === 'INC' ? t : byToken.get(t)?.name ?? t)),
    unknown: (text) => (text.match(TOKEN) || []).filter((t) => !byToken.has(t)),
    incidentsIn: (text) => [...new Set(text.match(TOKEN) || [])].filter((t) => t.startsWith('INC-') && byToken.has(t)),

    // A typed question -> the same question with stand-ins, and what it names.
    // known: { devices: [{id, hostname, display_name}], users: [], admins: [], policies: [] }
    mask(question, known) {
      const names = new Map(); // text -> [() => ({kind, token, ...})]
      const add = (text, make) => {
        const t = (text || '').trim();
        if (t.length < 3 || ORDINARY.has(t.toLowerCase()) || !question.toLowerCase().includes(t.toLowerCase())) return;
        const k = t.toLowerCase();
        names.set(k, [...(names.get(k) || []), make]);
      };
      for (const d of known.devices) for (const n of new Set([d.hostname, d.display_name])) add(n, () => ({ kind: 'device', token: api.device(d), id: d.id }));
      for (const u of known.users) for (const n of new Set([u, bare(u)])) add(n, () => ({ kind: 'user', token: api.user(u), name: u }));
      for (const a of known.admins) for (const n of new Set([a, bare(a)])) add(n, () => ({ kind: 'admin', token: api.admin(a), name: a }));
      for (const p of known.policies) add(p, () => ({ kind: 'policy', token: api.policy(p), name: p }));

      const mentions = []; const spans = [];
      for (const [name, makers] of [...names].sort((a, b) => b[0].length - a[0].length)) {
        const free = occurrences(question, name).filter((i) => !spans.some((s) => i < s.to && i + name.length > s.from));
        if (!free.length) continue;
        const found = makers.map((m) => m());
        mentions.push(...found);
        const text = [...new Set(found.map((f) => f.token))].join(' or ');
        for (const i of free) spans.push({ from: i, to: i + name.length, text });
      }
      let out = ''; let pos = 0;
      // What is left between known names loses anything that looks like a path, address, account, file or site.
      const clean = (s) => s.replace(PATHS, '[path]').replace(EMAILS, '[email]').replace(ACCOUNTS, '[account]').replace(ADDRESSES, '[address]').replace(FILES_AND_HOSTS, '[file or site]');
      for (const s of spans.sort((a, b) => a.from - b.from)) { out += clean(question.slice(pos, s.from)) + s.text; pos = s.to; }
      return { text: out + clean(question.slice(pos)), mentions };
    },
  };
  return api;
}

module.exports = { createAliases, bare };
