// Central engine, Phase 5: correlation rules and confidence scoring.
// Pure functions over a list of classified canonical events of ONE device.
// No database access. Every rule works only from fields that exist; where
// the evidence is missing it produces nothing ("insufficient"), never a guess.
//
// Seven rules. The assignment's rules 1 ("sensitive file access, then USB
// copy") and 3 ("USB connection, then sensitive transfer") are one rule here
// (sensitive_file_to_usb): they describe the same transfer, and a USB
// connection just before the copy is scored as supporting evidence.

const RULES_VERSION = 1;
const MAX_EVIDENCE = 50;
const STRENGTH_ORDER = ['weak', 'moderate', 'strong'];

// How much each kind of link is worth. A link that ties two events to the same
// file, process or destination counts for more than events that merely sit
// close together. Same device alone is worth nothing.
const LINK_WEIGHTS = Object.freeze({
  content_hash_match: 40,
  source_path_match: 30,
  path_hash_match: 30,
  destination_host_match: 25,
  process_match: 20,
  process_name_match: 10,
  usb_connected_before: 15,
  after_hours: 15,
  sequence_close_in_time: 10,
  cross_source: 10,
  source_reported_sensitive: 10,
  device_criticality: 10,
  outbound_bytes: 5,
});
// Data links: tie events together through the thing that moved.
const DATA_LINKS = new Set(['content_hash_match', 'source_path_match', 'path_hash_match', 'destination_host_match',
  'process_match', 'process_name_match', 'same_user_confirmed', 'same_user_inferred']);

// A link through the thing that moved. A shared user is a weaker link than
// these, so "strong" needs at least one of them (rules version 2).
const STRONG_LINKS = new Set(['content_hash_match', 'source_path_match', 'path_hash_match', 'destination_host_match',
  'process_match', 'process_name_match']);

const THRESHOLDS = Object.freeze({ strong: 70, moderate: 45, weak: 20 });

const ts = (e) => Date.parse(e.event_timestamp);
const lc = (s) => (typeof s === 'string' ? s.toLowerCase() : s);
const shortName = (id) => String(id || '').toLowerCase().split('\\').pop().split('@')[0];
const indicators = (e) => (Array.isArray(e.risk_indicators) ? e.risk_indicators : []);
const hasInd = (e, t) => indicators(e).includes(t);
const hasPrefix = (e, p) => indicators(e).some((x) => x.startsWith(p));

// -- identity: never more certain than the events say -----------------------
function identityOf(events) {
  const withUser = events.filter((e) => e.user_id && (e.user_attribution === 'confirmed' || e.user_attribution === 'inferred'));
  if (withUser.length === 0) return { status: 'unresolved', userId: null, note: 'no event in the group names a user' };
  const exact = (a, b) => (a.user_sid && b.user_sid ? lc(a.user_sid) === lc(b.user_sid) : lc(a.user_id) === lc(b.user_id));
  const first = withUser[0];
  const allExact = withUser.every((e) => exact(first, e));
  const allName = withUser.every((e) => shortName(e.user_id) === shortName(first.user_id));
  if (!allName) return { status: 'conflict', userId: null, note: 'events name different users' };
  const anyConfirmed = withUser.some((e) => e.user_attribution === 'confirmed');
  if (allExact && anyConfirmed) return { status: 'confirmed', userId: first.user_id, note: 'one user, confirmed by the operating system on at least one event' };
  return {
    status: 'inferred', userId: first.user_id,
    note: allExact ? 'one user, but only inferred (for example the console user at the time)' : 'user names match only by short name',
    multiple: withUser.length >= 2,
  };
}

// -- scoring ------------------------------------------------------------------
// links: [{ basis, weight?, detail }]. Each basis counts once.
function scoreGroup({ rule, evidence, links, windowSeconds, extraPoints = [] }) {
  const events = evidence.map((x) => x.event);
  const identity = identityOf(events);
  const all = [...links];
  if (identity.multiple || (identity.status === 'confirmed' && events.filter((e) => e.user_id).length >= 2)) {
    all.push({ basis: identity.status === 'confirmed' ? 'same_user_confirmed' : 'same_user_inferred',
      weight: identity.status === 'confirmed' ? 20 : 8, detail: 'the events name the same user' });
  }
  const modules = new Set(events.map((e) => e.source_module));
  if (modules.size >= 3) all.push({ basis: 'cross_source', weight: LINK_WEIGHTS.cross_source, detail: `${modules.size} different sources` });
  const seq = evidence.filter((x) => x.sequence !== false).map((x) => ts(x.event));
  if (seq.length >= 2 && Math.max(...seq) - Math.min(...seq) <= (windowSeconds * 1000) / 4) {
    all.push({ basis: 'sequence_close_in_time', weight: LINK_WEIGHTS.sequence_close_in_time, detail: 'the steps happened close together' });
  }
  const breakdown = [];
  const seen = new Set();
  for (const l of [...all, ...extraPoints]) {
    if (seen.has(l.basis)) continue;
    seen.add(l.basis);
    breakdown.push({ basis: l.basis, points: l.weight ?? LINK_WEIGHTS[l.basis] ?? 0, detail: l.detail });
  }
  let score = Math.min(100, breakdown.reduce((n, b) => n + b.points, 0));
  let strength = score >= THRESHOLDS.strong ? 'strong' : score >= THRESHOLDS.moderate ? 'moderate' : score >= THRESHOLDS.weak ? 'weak' : 'insufficient';
  const limits = [];
  if (strength === 'strong' && identity.status !== 'confirmed') {
    strength = 'moderate';
    limits.push(`capped at moderate: identity is ${identity.status}, not confirmed`);
  }
  if (strength === 'strong' && !breakdown.some((b) => STRONG_LINKS.has(b.basis))) {
    strength = 'moderate';
    limits.push('capped at moderate: no link through a file, process or destination, only user and time');
  }
  if (identity.status === 'conflict' && strength !== 'insufficient') {
    strength = 'weak';
    limits.push('capped at weak: the events name different users');
  }
  if (!breakdown.some((b) => DATA_LINKS.has(b.basis)) && strength !== 'insufficient' && strength !== 'weak') {
    strength = 'weak';
    limits.push('capped at weak: no link through a file, process, destination or user, only time and device');
  }
  return { score, strength, identity, breakdown, limits, modules: [...modules].sort() };
}

// Time windows over one list of events: for every event, the events at most
// windowMs before it (events at the same instant included). Only windows that no
// later window contains are returned, because evaluatePool drops the contained
// ones anyway. Linear after the sort: building every window's evidence first made
// a burst of a few thousand events (a bulk delete on a USB drive) quadratic and
// blocked the whole manager process for tens of seconds.
// Returns { events (sorted), windows: [{ lo, hi, end }] }, hi inclusive.
function slidingWindows(list, windowMs) {
  const events = [...list].sort((a, b) => ts(a) - ts(b));
  const times = events.map(ts);
  const windows = [];
  let lo = 0;
  for (let i = 0; i < events.length;) {
    let hi = i;
    while (hi + 1 < events.length && times[hi + 1] === times[i]) hi += 1;
    while (times[lo] < times[i] - windowMs) lo += 1;
    // The next instant's window starts at the same event: it contains this one.
    const contained = hi + 1 < events.length && times[lo] >= times[hi + 1] - windowMs;
    if (!contained) windows.push({ lo, hi, end: events[i] });
    i = hi + 1;
  }
  return { events, windows };
}

// The part of a window that buildGroup can keep: the first MAX_EVIDENCE events and the anchor.
function windowEvidence(events, { lo, hi, end }) {
  const head = events.slice(lo, Math.min(hi + 1, lo + MAX_EVIDENCE));
  return head.includes(end) ? head : [...head, end];
}

// Turns a rule's candidate into the object stored in the database.
// candidate.total: how many events it stands for, when evidence lists only a part.
function buildGroup(rule, candidate, config) {
  const unique = new Map();
  for (const x of candidate.evidence) if (!unique.has(x.event.event_id)) unique.set(x.event.event_id, x);
  let list = [...unique.values()].sort((a, b) => ts(a.event) - ts(b.event));
  const total = Math.max(list.length, candidate.total || 0);
  if (list.length > MAX_EVIDENCE) {
    const anchorId = candidate.anchor.event_id;
    const kept = list.filter((x) => x.event.event_id === anchorId);
    for (const x of list) if (kept.length < MAX_EVIDENCE && x.event.event_id !== anchorId) kept.push(x);
    list = kept.sort((a, b) => ts(a.event) - ts(b.event));
  }
  const s = scoreGroup({ rule, evidence: list, links: candidate.links, windowSeconds: config.windowSeconds, extraPoints: candidate.extraPoints });
  if (s.strength === 'insufficient') return { insufficient: true };
  const times = list.map((x) => ts(x.event));
  const end = Math.max(...times);
  const expires = end + config.windowSeconds * 1000;
  return {
    rule_id: rule.id,
    rule_version: rule.version,
    endpoint_id: candidate.anchor.endpoint_id,
    anchor_event_id: candidate.anchor.event_id,
    user_id: s.identity.userId,
    identity_status: s.identity.status,
    strength: s.strength,
    confidence_score: s.score,
    window_start: new Date(Math.min(...times)).toISOString(),
    window_end: new Date(end).toISOString(),
    sources: s.modules,
    events_total: total,
    expires_at: new Date(expires).toISOString(),
    explanation: {
      rule: { id: rule.id, version: rule.version, title: rule.title, window_seconds: config.windowSeconds },
      summary: candidate.summary,
      identity: { status: s.identity.status, note: s.identity.note },
      score: { total: s.score, strength: s.strength, breakdown: s.breakdown, limits: s.limits },
      not_listed: total > list.length ? total - list.length : 0,
      limitations: rule.limitations,
    },
    evidence: list.map((x, i) => ({
      event_id: x.event.event_id, role: x.role, sequence_no: i + 1, link_basis: x.basis || [], note: x.why ? String(x.why).slice(0, 300) : null,
    })),
  };
}

// -- shared lookups -------------------------------------------------------------
function buildIndex(pool) {
  const ix = { pool, scansByPath: new Map(), filesByHash: new Map(), usbConnects: [], uploads: [], network: [], files: [] };
  const add = (m, k, v) => { if (k) { if (!m.has(k)) m.set(k, []); m.get(k).push(v); } };
  for (const e of pool) {
    const sensitiveScan = (e.source_module === 'file_classification'
      && (e.classification === 'confidential' || e.classification === 'restricted' || hasInd(e, 'sensitive_findings')))
      || e.source_module === 'pii_discovery';
    if (sensitiveScan) add(ix.scansByPath, e.file_path_hash, e);
    if (e.source_module === 'file_activity') { ix.files.push(e); add(ix.filesByHash, e.file_content_hash, e); }
    if (e.source_module === 'usb' && e.event_type === 'usb.connected' && hasInd(e, 'class:mass_storage')) ix.usbConnects.push(e);
    if (e.source_module === 'browser_upload') { ix.uploads.push(e); add(ix.filesByHash, e.file_content_hash, e); }
    if (e.source_module === 'network') ix.network.push(e);
  }
  return ix;
}

// Is the file behind event E known to be sensitive? Looks, in order, at: the
// file's own path, the path it was copied or moved from, and other events with
// the same content hash. Returns null when there is no such evidence.
function sensitivityOf(E, ix, cfg) {
  const t = ts(E);
  const from = t - cfg.lookbackSeconds * 1000;
  const to = t + cfg.scanLagSeconds * 1000;
  const scan = (hash) => (ix.scansByPath.get(hash) || []).filter((s) => ts(s) >= from && ts(s) <= to)
    .sort((a, b) => Math.abs(ts(a) - t) - Math.abs(ts(b) - t))[0];
  const evidence = [];
  const links = [];
  const own = E.file_path_hash && scan(E.file_path_hash);
  if (own) {
    evidence.push({ event: own, role: 'sensitive_scan', sequence: false, basis: ['path_hash_match'], why: 'this file path was found sensitive by a scan' });
    links.push({ basis: 'path_hash_match', detail: 'same file path as a sensitive scan result' });
  }
  const src = [E.meta && E.meta.source_path_hash, E.meta && E.meta.old_path_hash].filter(Boolean);
  for (const h of src) {
    const s = scan(h);
    if (s) {
      evidence.push({ event: s, role: 'sensitive_scan', sequence: false, basis: ['source_path_match'], why: 'the file was copied or moved from a path found sensitive' });
      links.push({ basis: 'source_path_match', detail: 'copied or moved from a path that a scan found sensitive' });
      break;
    }
  }
  if (E.file_content_hash) {
    for (const F of ix.filesByHash.get(E.file_content_hash) || []) {
      if (F.event_id === E.event_id || ts(F) > t || ts(F) < from) continue;
      const paths = [F.file_path_hash, F.meta && F.meta.source_path_hash].filter(Boolean);
      const s = paths.map(scan).find(Boolean);
      if (s) {
        evidence.push({ event: F, role: 'origin_file', sequence: false, basis: ['content_hash_match'], why: 'same file content seen earlier on a sensitive path' });
        evidence.push({ event: s, role: 'sensitive_scan', sequence: false, basis: ['content_hash_match'], why: 'scan result for that earlier file' });
        links.push({ basis: 'content_hash_match', detail: 'same content hash as a file on a sensitive path' });
        break;
      }
    }
  }
  return links.length ? { evidence, links } : null;
}

const sourceReportedSensitive = (e) => e.classification === 'confidential' || e.classification === 'restricted'
  || hasInd(e, 'pii_content') || hasPrefix(e, 'pii:');

// -- rules ---------------------------------------------------------------------
const RULES = [
  {
    id: 'sensitive_file_to_usb', version: RULES_VERSION,
    title: 'Sensitive file copied to a USB drive',
    defaults: { enabled: true, windowSeconds: 600, lookbackSeconds: 86400, scanLagSeconds: 300 },
    limitations: ['File events record writes, not reads, so "access" means the file was found sensitive and then written to USB.',
      'Needs the file event to report a USB location and a source path or content hash.'],
    evaluate(ix, cfg) {
      const out = [];
      for (const C of ix.files) {
        if (C.file_location_type !== 'usb' || C.event_type === 'file.delete') continue;
        const sens = sensitivityOf(C, ix, cfg);
        if (!sens) continue;
        const evidence = [{ event: C, role: 'transfer', basis: sens.links.map((l) => l.basis), why: `${C.event_type} onto a USB location` }, ...sens.evidence];
        const links = [...sens.links];
        const U = ix.usbConnects.filter((u) => ts(u) <= ts(C) && ts(u) >= ts(C) - cfg.windowSeconds * 1000).sort((a, b) => ts(b) - ts(a))[0];
        if (U) {
          evidence.push({ event: U, role: 'usb_connected', basis: ['usb_connected_before'], why: 'a storage device was connected shortly before' });
          links.push({ basis: 'usb_connected_before', detail: 'a USB storage device was connected shortly before the copy' });
        }
        out.push({ anchor: C, evidence, links, summary: 'A file found sensitive was written to a USB location' + (U ? ' shortly after a USB storage device was connected.' : '.') });
      }
      return out;
    },
  },
  {
    id: 'sensitive_file_to_browser_upload', version: RULES_VERSION,
    title: 'Sensitive file chosen for a browser upload',
    defaults: { enabled: true, windowSeconds: 600, lookbackSeconds: 86400, scanLagSeconds: 300 },
    limitations: ['The upload event records the file chosen, not that the upload finished (see the network rule).'],
    evaluate(ix, cfg) {
      const out = [];
      for (const B of ix.uploads) {
        const sens = sensitivityOf(B, ix, cfg);
        if (!sens) continue; // a source-reported rating alone is one event, not a correlation
        const evidence = [{ event: B, role: 'upload', basis: sens.links.map((l) => l.basis), why: 'file selected for upload in a browser' }, ...sens.evidence];
        const extra = sourceReportedSensitive(B)
          ? [{ basis: 'source_reported_sensitive', detail: 'the upload event itself reports sensitive content' }] : [];
        out.push({ anchor: B, evidence, links: sens.links, extraPoints: extra, summary: 'A file found sensitive elsewhere was chosen for upload in a browser.' });
      }
      return out;
    },
  },
  {
    id: 'browser_upload_network_destination', version: RULES_VERSION,
    title: 'Browser upload matched by network traffic to the same destination',
    defaults: { enabled: true, windowSeconds: 600 },
    limitations: ['Matches by destination host name; traffic that has no host name recorded cannot be matched.',
      'A browser network process may have a different process id from the tab, so id equality is a bonus, not a requirement.'],
    evaluate(ix, cfg) {
      const out = [];
      for (const B of ix.uploads) {
        const host = lc(B.destination_host);
        if (!host) continue;
        const flows = ix.network.filter((N) => lc(N.destination_host) === host
          && ts(N) >= ts(B) - 60000 && ts(N) <= ts(B) + cfg.windowSeconds * 1000).slice(0, 20);
        if (flows.length === 0) continue;
        const links = [{ basis: 'destination_host_match', detail: `network traffic to the same destination host (${flows.length} flow${flows.length > 1 ? 's' : ''})` }];
        const evidence = [{ event: B, role: 'upload', basis: ['destination_host_match'], why: 'upload destination' }];
        for (const N of flows) {
          const b = ['destination_host_match'];
          if (B.process_id != null && N.process_id === B.process_id && lc(N.process_name) === lc(B.process_name)) b.push('process_match');
          else if (B.process_name && lc(N.process_name) === lc(B.process_name)) b.push('process_name_match');
          evidence.push({ event: N, role: 'network_flow', basis: b, why: 'network flow to the upload destination' });
        }
        if (evidence.some((x) => x.basis.includes('process_match'))) links.push({ basis: 'process_match', detail: 'same process id and name as the browser' });
        else if (evidence.some((x) => x.basis.includes('process_name_match'))) links.push({ basis: 'process_name_match', detail: 'same process name as the browser' });
        if (flows.some((N) => Number(N.meta && N.meta.bytes_sent_delta) > 0)) links.push({ basis: 'outbound_bytes', detail: 'data was sent in at least one flow' });
        out.push({ anchor: B, evidence, links, summary: 'Network traffic to the upload destination was seen around the upload.' });
      }
      return out;
    },
  },
  {
    id: 'repeated_file_operations', version: 2,
    title: 'Many suspicious file operations by one user',
    defaults: { enabled: true, windowSeconds: 600, lookbackSeconds: 86400, scanLagSeconds: 300, minEvents: 5 },
    limitations: ['Suspicious means: copy, move, rename or delete on a USB location, or on a path a scan found sensitive.',
      'Events with no resolved user are never grouped.'],
    evaluate(ix, cfg) {
      const ops = ix.files.filter((e) => /^file\.(copy|move|rename|delete)$/.test(e.event_type) && e.user_id
        && (e.user_attribution === 'confirmed' || e.user_attribution === 'inferred')
        && (e.file_location_type === 'usb' || sensitivityOf(e, ix, cfg)));
      const byUser = new Map();
      for (const e of ops) { const k = shortName(e.user_id); if (!byUser.has(k)) byUser.set(k, []); byUser.get(k).push(e); }
      const out = [];
      for (const list of byUser.values()) {
        const { events, windows } = slidingWindows(list, cfg.windowSeconds * 1000);
        for (const w of windows) {
          const count = w.hi - w.lo + 1;
          if (count < cfg.minEvents) continue;
          const extra = Math.min(30, 5 * (count - cfg.minEvents + 1));
          out.push({
            anchor: w.end, total: count, evidence: windowEvidence(events, w).map((e) => ({ event: e, role: 'file_operation', basis: [], why: e.event_type })),
            links: [],
            extraPoints: [{ basis: 'event_count', weight: 20 + extra, detail: `${count} suspicious operations in ${cfg.windowSeconds / 60} minutes (threshold ${cfg.minEvents})` }],
            summary: `${count} suspicious file operations by the same user within ${cfg.windowSeconds / 60} minutes.`,
          });
        }
      }
      return out;
    },
  },
  {
    id: 'sensitive_file_after_hours', version: RULES_VERSION,
    title: 'Sensitive file activity outside working hours',
    defaults: { enabled: false, windowSeconds: 600, lookbackSeconds: 86400, scanLagSeconds: 300, afterHours: null },
    limitations: ['Off until afterHours is configured: {"startHour":19,"endHour":7,"utcOffsetMinutes":300}. No time zone is assumed.',
      'This is a fixed-hours rule. Behavioural baselines belong to UEBA.'],
    evaluate(ix, cfg) {
      const ah = cfg.afterHours;
      if (!ah || !Number.isInteger(ah.startHour) || !Number.isInteger(ah.endHour) || !Number.isInteger(ah.utcOffsetMinutes)) return [];
      const isAfter = (e) => {
        const local = new Date(ts(e) + ah.utcOffsetMinutes * 60000);
        const h = local.getUTCHours();
        return ah.startHour > ah.endHour ? (h >= ah.startHour || h < ah.endHour) : (h >= ah.startHour && h < ah.endHour);
      };
      const out = [];
      for (const E of [...ix.files, ...ix.uploads]) {
        if (E.event_type === 'file.delete' || !isAfter(E)) continue;
        const sens = sensitivityOf(E, ix, cfg);
        if (!sens) continue;
        out.push({
          anchor: E, evidence: [{ event: E, role: 'file_operation', basis: sens.links.map((l) => l.basis), why: `${E.event_type} outside working hours` }, ...sens.evidence],
          links: sens.links, extraPoints: [{ basis: 'after_hours', detail: 'the activity was outside the configured working hours' }],
          summary: 'Activity on a file found sensitive happened outside the configured working hours.',
        });
      }
      return out;
    },
  },
  {
    id: 'repeated_violations_cross_module', version: 2,
    title: 'Repeated policy violations across several modules',
    defaults: { enabled: true, windowSeconds: 1800, minEvents: 3, minModules: 2, perModuleCap: 5 },
    limitations: ['A violation is an event a source blocked or alerted on, or where a control failed.',
      'Events with no resolved user are never grouped.', 'At most 5 events per module count towards the score.'],
    evaluate(ix, cfg) {
      const bad = ix.pool.filter((e) => ['blocked', 'alert', 'control_failed'].includes(e.policy_violation) && e.user_id
        && (e.user_attribution === 'confirmed' || e.user_attribution === 'inferred'));
      const byUser = new Map();
      for (const e of bad) { const k = shortName(e.user_id); if (!byUser.has(k)) byUser.set(k, []); byUser.get(k).push(e); }
      const out = [];
      for (const list of byUser.values()) {
        const { events, windows } = slidingWindows(list, cfg.windowSeconds * 1000);
        for (const w of windows) {
          const count = w.hi - w.lo + 1;
          const modules = new Map();
          for (let i = w.lo; i <= w.hi; i += 1) modules.set(events[i].source_module, (modules.get(events[i].source_module) || 0) + 1);
          if (count < cfg.minEvents || modules.size < cfg.minModules) continue;
          const counted = [...modules.values()].reduce((n, m) => n + Math.min(cfg.perModuleCap, m), 0);
          out.push({
            anchor: w.end, total: count, evidence: windowEvidence(events, w).map((e) => ({ event: e, role: 'violation', basis: [], why: `${e.policy_violation} by ${e.source_module}` })),
            links: [],
            extraPoints: [
              { basis: 'event_count', weight: Math.min(40, counted * 10), detail: `${count} violations (at most ${cfg.perModuleCap} per module counted)` },
              { basis: 'modules', weight: Math.min(20, (modules.size - 1) * 10), detail: `${modules.size} different modules` },
            ],
            summary: `${count} policy violations from ${modules.size} modules by the same user within ${cfg.windowSeconds / 60} minutes.`,
          });
        }
      }
      return out;
    },
  },
  {
    id: 'critical_device_activity', version: 2,
    title: 'Suspicious activity on a high-criticality device',
    defaults: { enabled: true, windowSeconds: 1800, minEvents: 2, minModules: 2 },
    limitations: ['Device criticality is entered by an administrator; with none set this rule never fires.',
      'This is a device-level association. Without a user link it cannot be stronger than weak.'],
    evaluate(ix, cfg) {
      const hot = ix.pool.filter((e) => (e.device_criticality === 'high' || e.device_criticality === 'critical')
        && (e.severity === 'medium' || e.severity === 'high' || e.severity === 'critical'));
      const out = [];
      for (const end of hot) {
        const cluster = hot.filter((e) => ts(e) <= ts(end) && ts(e) >= ts(end) - cfg.windowSeconds * 1000);
        const modules = new Set(cluster.map((e) => e.source_module));
        if (cluster.length < cfg.minEvents || modules.size < cfg.minModules) continue;
        out.push({
          anchor: end, evidence: cluster.slice(-20).map((e) => ({ event: e, role: 'critical_device_event', basis: ['device_criticality'], why: `${e.severity} ${e.security_category}` })),
          links: [],
          extraPoints: [
            { basis: 'device_criticality', detail: `the device is marked ${end.device_criticality}` },
            { basis: 'event_count', weight: Math.min(25, cluster.length * 5), detail: `${cluster.length} medium-or-higher events` },
            { basis: 'modules', weight: Math.min(20, (modules.size - 1) * 10), detail: `${modules.size} different modules` },
          ],
          summary: `${cluster.length} medium-or-higher events from ${modules.size} modules on a ${end.device_criticality}-criticality device.`,
        });
      }
      return out;
    },
  },
];

module.exports = { slidingWindows, RULES, RULES_VERSION, LINK_WEIGHTS, THRESHOLDS, MAX_EVIDENCE, buildIndex, buildGroup, scoreGroup, identityOf, sensitivityOf, STRENGTH_ORDER };
