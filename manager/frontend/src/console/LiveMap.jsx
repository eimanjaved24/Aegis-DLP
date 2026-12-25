import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { Activity, Ban, Clock, Monitor, Pause, Play, RotateCcw } from 'lucide-react';
import { supabase } from '../supabaseClient';
import { useEndpoints } from '../hooks/useEndpoints';
import { ACTION_LABELS, SOURCE_LABELS } from '../components/incidentLabels';
import { CountUp } from './charts';
import './LiveMap.css';

// Live data-flow map. Every packet is a REAL incident row: it leaves its
// endpoint, passes through the channel that caught it (USB, clipboard...),
// is judged by the Aegis policy engine, and lands on its outcome. Nothing is
// simulated. With no incidents the map just idles.
//
// New incidents are picked up two ways: a realtime subscription (instant, if
// `incidents` is in the supabase_realtime publication) and a 6s poll for rows
// newer than the last one seen (the backstop that always works). Rows are
// de-duplicated by id, so both can run together.

/* ---------- geometry (SVG user units) ---------- */

const W = 860;
const X = { ep: 124, ch: 356, ae: 552, out: 762 };
const EP_HALF = 92;
const CH_HALF = 62;
const AE_R = 44;
const OUT_HALF = 58;
const MAX_EP = 9;

const CHANNELS = ['usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'bluetooth', 'network', 'phishing_url', 'phishing_email', 'pii_discovery', 'screen_text', 'screenshot', 'webcam'];
const SHORT = { usb: 'USB', file_copy: 'File copy', clipboard: 'Clipboard', printing: 'Print', browser_upload: 'Upload', bluetooth: 'Bluetooth', network: 'Network', phishing_url: 'Phish URL', phishing_email: 'Phish email', pii_discovery: 'PII found', screen_text: 'Screen text', screenshot: 'Screenshot', webcam: 'Webcam' };
const OUTCOMES = [
  ['blocked', 'var(--crit)'],
  ['logged', 'var(--warn)'],
  ['allowed', 'var(--ok)'],
];
const OUT_COLOR = Object.fromEntries(OUTCOMES);
const outcomeKey = (a) => (a === 'blocked' || a === 'allowed' ? a : 'logged');

const H = 40 + CHANNELS.length * 50;
const MID = H / 2;
const span = H - 50;
const chY = (j) => 34 + (j + 0.5) * (span / CHANNELS.length);
const epY = (i, n) => 34 + (i + 0.5) * (span / n);
const outY = (k) => MID + (k - 1) * 120;

const pathD = (a, b) => {
  const cx = (a[0] + b[0]) / 2;
  return `M${a[0]} ${a[1]} C${cx} ${a[1]} ${cx} ${b[1]} ${b[0]} ${b[1]}`;
};
function bez(a, b, t) {
  const cx = (a[0] + b[0]) / 2;
  const u = 1 - t;
  return [
    u * u * u * a[0] + 3 * u * u * t * cx + 3 * u * t * t * cx + t * t * t * b[0],
    u * u * u * a[1] + 3 * u * u * t * a[1] + 3 * u * t * t * b[1] + t * t * t * b[1],
  ];
}
const ease = (p) => (p < 0.5 ? 2 * p * p : 1 - (-2 * p + 2) ** 2 / 2);

// endpoint -> channel -> (through channel) -> Aegis -> (through Aegis) -> outcome
const buildSegs = (ey, cy, oy) => [
  { a: [X.ep + EP_HALF, ey], b: [X.ch - CH_HALF, cy], ms: 900 },
  { a: [X.ch - CH_HALF, cy], b: [X.ch + CH_HALF, cy], ms: 180 },
  { a: [X.ch + CH_HALF, cy], b: [X.ae - AE_R, MID], ms: 700 },
  { a: [X.ae - AE_R, MID], b: [X.ae + AE_R, MID], ms: 260 },
  { a: [X.ae + AE_R, MID], b: [X.out - OUT_HALF, oy], ms: 700 },
];

/* ---------- data ---------- */

const SELECT = 'id,source,summary,action_taken,created_at,endpoints(id,hostname,display_name)';
const POLL_MS = 6000;
const MAX_QUEUE = 30;
const LOAD = 1000;
const DAY = 864e5;
// Counts cover the smallest window that actually contains incidents, so a quiet
// day does not leave the map blank when older data exists (same idea as the
// dashboard's "auto" range).
const WINDOWS = [[1, '24h'], [7, '7 days'], [30, '30 days'], [90, '90 days']];
const TRAIL = 5;

const toEvent = (r) => ({
  id: r.id,
  source: r.source,
  action: outcomeKey(r.action_taken),
  actionRaw: r.action_taken,
  summary: r.summary,
  epId: r.endpoints?.id ?? null,
  host: r.endpoints?.display_name || r.endpoints?.hostname || 'Unknown host',
  at: r.created_at,
});

const ago = (iso, now) => {
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 10) return 'just now';
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
};
const clip = (s, n) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const reduceMotion = () => typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;

/* ---------- a packet in flight ---------- */

function Packet({ segs, color, filter, onStage, onDone }) {
  const dots = useRef([]);
  const cb = useRef({ onStage, onDone });
  useEffect(() => {
    cb.current = { onStage, onDone };
  });

  useEffect(() => {
    const total = segs.reduce((s, x) => s + x.ms, 0);
    const at = (e) => {
      let t = Math.max(0, Math.min(e, total));
      for (let i = 0; i < segs.length; i++) {
        const s = segs[i];
        if (t <= s.ms || i === segs.length - 1) {
          const p = Math.min(1, t / s.ms);
          return { pos: bez(s.a, s.b, i === 1 || i === 3 ? p : ease(p)), seg: i };
        }
        t -= s.ms;
      }
      return null;
    };
    let stage = 0;
    let raf;
    const t0 = performance.now();
    const frame = (now) => {
      const e = now - t0;
      const head = at(e);
      if (head.seg !== stage) {
        for (let s = stage + 1; s <= head.seg; s++) cb.current.onStage(s);
        stage = head.seg;
      }
      dots.current.forEach((c, k) => {
        if (!c) return;
        const lag = e - k * 55;
        const p = at(lag);
        c.setAttribute('cx', p.pos[0].toFixed(1));
        c.setAttribute('cy', p.pos[1].toFixed(1));
        c.style.opacity = lag < 0 ? 0 : String(Math.max(0, 1 - k * 0.19));
        c.style.fill = p.seg >= 4 ? color : 'var(--a1)';
      });
      if (e >= total) {
        cb.current.onDone();
        return;
      }
      raf = requestAnimationFrame(frame);
    };
    raf = requestAnimationFrame(frame);
    return () => cancelAnimationFrame(raf);
  }, [segs, color]);

  return (
    <g filter={`url(#${filter})`} style={{ pointerEvents: 'none' }}>
      {Array.from({ length: TRAIL }, (_, k) => (
        <circle key={k} ref={(el) => (dots.current[k] = el)} r={Math.max(1.6, 4.6 - k * 0.6)} style={{ opacity: 0 }} />
      ))}
    </g>
  );
}

/* ---------- nodes ---------- */

function Ring({ k, w, h, rx }) {
  return k > 0 ? <rect key={k} className="lm-ring" width={w} height={h} rx={rx} /> : null;
}

function EndpointNode({ n, y, count, pulse }) {
  const w = EP_HALF * 2;
  return (
    <g className={`lm-node${count > 0 ? '' : ' idle'}`} transform={`translate(${X.ep - EP_HALF},${y - 17})`}>
      <Ring k={pulse} w={w} h={34} rx={9} />
      <rect className={`lm-box${n.more ? ' dashed' : ''}`} width={w} height={34} rx={9} />
      {!n.more && <circle cx={14} cy={17} r={4} style={{ fill: n.online ? 'var(--ok)' : 'var(--mute)' }} />}
      <text x={n.more ? w / 2 : 26} y={21} textAnchor={n.more ? 'middle' : 'start'}>{clip(n.label, 14)}</text>
      {count > 0 && <text className="lm-cnt" x={w - 10} y={21} textAnchor="end">{count}</text>}
      <title>{n.label}{n.online === false ? ' (offline)' : ''}</title>
    </g>
  );
}

function ChannelNode({ id, y, count, pulse }) {
  const w = CH_HALF * 2;
  return (
    <g className={`lm-node${count > 0 ? '' : ' idle'}`} transform={`translate(${X.ch - CH_HALF},${y - 15})`}>
      <Ring k={pulse} w={w} h={30} rx={8} />
      <rect className="lm-box" width={w} height={30} rx={8} />
      <text x={12} y={19}>{SHORT[id]}</text>
      {count > 0 && <text className="lm-cnt" x={w - 9} y={19} textAnchor="end">{count}</text>}
      <title>{SOURCE_LABELS[id] || id}</title>
    </g>
  );
}

function AegisNode({ pulse, gid }) {
  return (
    <g transform={`translate(${X.ae},${MID})`}>
      <circle className="lm-orbit" r={AE_R + 12} />
      {pulse > 0 && <circle key={pulse} className="lm-ring" r={AE_R} />}
      <circle className="lm-core" r={AE_R} />
      <g transform="scale(.5) translate(0,-3)">
        <path d="M0 -56 L-40 -42 V4 C-40 32 -22 50 0 62 Z" fill={`url(#${gid})`} />
        <path d="M0 -56 L40 -42 V4 C40 32 22 50 0 62 Z" fill="none" style={{ stroke: 'var(--a1)' }} strokeWidth="5" strokeLinejoin="round" />
      </g>
      <text className="lm-lbl" y={AE_R + 34} textAnchor="middle">Aegis policy engine</text>
    </g>
  );
}

function OutcomeNode({ k, color, y, count, pulse }) {
  const w = OUT_HALF * 2;
  return (
    <g className="lm-node out" transform={`translate(${X.out - OUT_HALF},${y - 19})`} style={{ '--oc': color }}>
      <Ring k={pulse} w={w} h={38} rx={10} />
      <rect className="lm-box oc" width={w} height={38} rx={10} />
      <text x={14} y={24}>{ACTION_LABELS[k] || k}</text>
      <text className="lm-cnt big" x={w - 12} y={24} textAnchor="end">{count}</text>
    </g>
  );
}

/* ---------- page ---------- */

export default function LiveMap({ t = (x) => x }) {
  const uid = useId().replace(/[^a-zA-Z0-9]/g, '');
  const gid = `lmg${uid}`;
  const fid = `lmf${uid}`;
  const { endpoints } = useEndpoints();

  const [ready, setReady] = useState(false);
  const [win, setWin] = useState('24h');
  const [error, setError] = useState(null);
  const [base, setBase] = useState({ ep: {}, ch: {}, out: {} });
  const [counts, setCounts] = useState({ ep: {}, ch: {}, out: {} });
  const [feed, setFeed] = useState([]);
  const [packets, setPackets] = useState([]);
  const [pulse, setPulse] = useState({});
  const [seen, setSeen] = useState(() => new Set());
  const [paused, setPaused] = useState(false);
  const [now, setNow] = useState(() => Date.now());

  const queue = useRef([]);
  const seenIds = useRef(new Set());
  const cursor = useRef('1970-01-01T00:00:00Z');
  const recent = useRef([]);
  const alive = useRef(true);
  const pid = useRef(0);

  /* which endpoints get a node: busiest in the counted window first, then by name */
  const nodes = useMemo(() => {
    const sorted = [...endpoints].sort((a, b) => (base.ep[b.id] || 0) - (base.ep[a.id] || 0) || (a.hostname || '').localeCompare(b.hostname || ''));
    const shown = sorted.slice(0, MAX_EP).map((e) => ({ id: e.id, label: e.display_name || e.hostname || 'endpoint', online: e.status === 'online' }));
    const extra = sorted.slice(MAX_EP);
    if (extra.length) shown.push({ id: '__more', label: `+${extra.length} more`, more: true, ids: new Set(extra.map((e) => e.id)) });
    return shown;
  }, [endpoints, base.ep]);
  const nodesRef = useRef(nodes);
  useEffect(() => {
    nodesRef.current = nodes;
  }, [nodes]);

  const bump = useCallback((key) => setPulse((p) => ({ ...p, [key]: (p[key] || 0) + 1 })), []);
  const add = useCallback((group, key) => setCounts((c) => ({ ...c, [group]: { ...c[group], [key]: (c[group][key] || 0) + 1 } })), []);
  const epKey = (ev) => {
    const list = nodesRef.current;
    const hit = list.find((n) => n.id === ev.epId);
    if (hit) return hit.id;
    return list.find((n) => n.more && n.ids.has(ev.epId))?.id ?? null;
  };

  /* an event reaches the screen: fly it, or apply it instantly */
  const launch = useCallback((ev, instant) => {
    const key = epKey(ev);
    if (!ev.replay) {
      setFeed((f) => [ev, ...f.filter((x) => x.id !== ev.id)].slice(0, 8));
      if (key) add('ep', key);
    }
    if (key) setSeen((s) => (s.has(`${key}|${ev.source}`) ? s : new Set(s).add(`${key}|${ev.source}`)));
    if (instant) {
      if (!ev.replay) {
        add('ch', ev.source);
        add('out', ev.action);
      }
      return;
    }
    const list = nodesRef.current;
    const idx = list.findIndex((n) => n.id === key);
    const ey = idx >= 0 ? epY(idx, list.length) : MID;
    const cj = Math.max(0, CHANNELS.indexOf(ev.source));
    const ok = OUTCOMES.findIndex(([k]) => k === ev.action);
    if (key) bump(`ep:${key}`);
    const id = (pid.current += 1);
    setPackets((p) => [...p, { id, ev, key, segs: buildSegs(ey, chY(cj), outY(ok)) }]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const enqueue = useCallback((events) => {
    for (const ev of events) {
      if (queue.current.length >= MAX_QUEUE) launch(queue.current.shift(), true); // backlog: apply without animation
      queue.current.push(ev);
    }
  }, [launch]);

  /* initial load, then watch for new incidents */
  useEffect(() => {
    alive.current = true;
    const ids = seenIds.current;

    const fetchNew = async () => {
      const { data, error: e } = await supabase.from('incidents').select(SELECT).gt('created_at', cursor.current).order('created_at', { ascending: true }).limit(50);
      if (!alive.current || e || !data?.length) return;
      cursor.current = data[data.length - 1].created_at;
      const fresh = data.filter((r) => !ids.has(r.id));
      fresh.forEach((r) => ids.add(r.id));
      enqueue(fresh.map(toEvent));
    };

    (async () => {
      const res = await supabase.from('incidents').select(SELECT).order('created_at', { ascending: false }).limit(LOAD);
      if (!alive.current) return;
      setError(res.error?.message || null);
      const rows = res.data || [];
      rows.forEach((r) => ids.add(r.id));
      if (rows.length) cursor.current = rows[0].created_at;

      const events = rows.map(toEvent);
      const age = (ev) => Date.now() - new Date(ev.at).getTime();
      const hit = WINDOWS.find(([d]) => events.some((ev) => age(ev) <= d * DAY));
      const [days, label] = hit || [Infinity, rows.length >= LOAD ? `newest ${LOAD}` : 'all time'];
      const inWin = events.filter((ev) => age(ev) <= days * DAY);

      const b = { ep: {}, ch: {}, out: {} };
      for (const ev of inWin) {
        if (ev.epId) b.ep[ev.epId] = (b.ep[ev.epId] || 0) + 1;
        b.ch[ev.source] = (b.ch[ev.source] || 0) + 1;
        b.out[ev.action] = (b.out[ev.action] || 0) + 1;
      }
      setWin(label);
      setBase(b);
      setCounts(b);
      recent.current = events.slice(0, 8);
      setFeed(recent.current);
      setSeen(new Set(inWin.map((ev) => `${ev.epId}|${ev.source}`)));
      setReady(true);
    })();

    let soon;
    const channel = supabase
      .channel(`live-map-${crypto.randomUUID()}`)
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'incidents' }, () => {
        clearTimeout(soon);
        soon = setTimeout(fetchNew, 300);
      })
      .subscribe();
    const poll = setInterval(fetchNew, POLL_MS);
    const clock = setInterval(() => setNow(Date.now()), 15000);
    return () => {
      alive.current = false;
      clearTimeout(soon);
      clearInterval(poll);
      clearInterval(clock);
      supabase.removeChannel(channel);
    };
  }, [enqueue]);

  /* release queued events one at a time so bursts stay readable */
  useEffect(() => {
    if (!ready) return undefined;
    const id = setInterval(() => {
      if (paused || document.hidden || queue.current.length === 0) return;
      if (reduceMotion()) {
        launch(queue.current.shift(), true);
        return;
      }
      if (packets.length >= 10) return;
      launch(queue.current.shift(), false);
    }, 260);
    return () => clearInterval(id);
  }, [ready, paused, launch, packets.length]);

  const replay = () => {
    if (reduceMotion()) return;
    const ev = [...recent.current].reverse().map((e) => ({ ...e, replay: true, id: `replay-${e.id}-${Date.now()}` }));
    queue.current.push(...ev);
  };

  const onStage = (p, s) => {
    if (s === 1) {
      bump(`ch:${p.ev.source}`);
      if (!p.ev.replay) add('ch', p.ev.source);
    }
    if (s === 3) bump('ae');
  };
  const onDone = (p) => {
    bump(`out:${p.ev.action}`);
    if (!p.ev.replay) add('out', p.ev.action);
    setPackets((list) => list.filter((x) => x.id !== p.id));
  };

  /* header numbers */
  const online = endpoints.filter((e) => e.status === 'online').length;
  const total24 = OUTCOMES.reduce((s, [k]) => s + (counts.out[k] || 0), 0);
  const last = feed[0];

  return (
    <div className="ac-pg">
      <h1 className="ac-h1">{t('Live Map')}</h1>
      <p className="ac-sub">{t('Real incidents flowing from endpoints, through Aegis, to their outcome.')}</p>
      {error && <p className="ac-err">Some data failed to load: {error}</p>}

      <div className="ac-grid">
        <div className="ac-card ac-k" style={{ '--c': 'var(--ok)' }}>
          <Monitor aria-hidden="true" />
          <div><p>Endpoints online</p><strong><CountUp to={online} /></strong> <small>of {endpoints.length}</small></div>
        </div>
        <div className="ac-card ac-k" style={{ '--c': 'var(--a1)', animationDelay: '70ms' }}>
          <Activity aria-hidden="true" />
          <div><p>Events, {win}</p><strong><CountUp to={total24} /></strong> <small>and live</small></div>
        </div>
        <div className="ac-card ac-k" style={{ '--c': 'var(--crit)', animationDelay: '140ms' }}>
          <Ban aria-hidden="true" />
          <div><p>Blocked, {win}</p><strong><CountUp to={counts.out.blocked || 0} /></strong> <small>and live</small></div>
        </div>
        <div className="ac-card ac-k" style={{ '--c': 'var(--warn)', animationDelay: '210ms' }}>
          <Clock aria-hidden="true" />
          <div><p>Last event</p><strong style={{ fontSize: 15 }}>{last ? ago(last.at, now) : '—'}</strong></div>
        </div>
      </div>

      <div className="lm-grid">
        <div className="ac-card lm-card">
          <div className="lm-head">
            <div>
              <h2 className="ac-h2">Data flow</h2>
              <p className="ac-d" style={{ margin: 0 }}>Each packet is one real incident. Counts cover the last {win} plus anything new.</p>
            </div>
            <div className="lm-ctl">
              <span className={`lm-live${paused ? ' off' : ''}`}><i />{paused ? 'PAUSED' : 'LIVE'}</span>
              <button type="button" className="ac-btn ghost lm-b" onClick={() => setPaused((p) => !p)}>
                {paused ? <Play aria-hidden="true" /> : <Pause aria-hidden="true" />}
                {paused ? 'Resume' : 'Pause'}
              </button>
              <button type="button" className="ac-btn ghost lm-b" onClick={replay} disabled={recent.current.length === 0} title="Re-play the latest incidents as an animation">
                <RotateCcw aria-hidden="true" />Replay recent
              </button>
            </div>
          </div>

          <svg className="lm-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Live data-flow map: endpoints to channels to the Aegis policy engine to outcomes">
            <defs>
              <linearGradient id={gid} x1="0" y1="0" x2="1" y2="1">
                <stop offset="0" style={{ stopColor: 'var(--a1)' }} />
                <stop offset="1" style={{ stopColor: 'var(--a2)' }} />
              </linearGradient>
              <filter id={fid} x="-50%" y="-50%" width="200%" height="200%">
                <feGaussianBlur stdDeviation="2.2" result="b" />
                <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
              </filter>
            </defs>

            {['ENDPOINTS', 'CHANNELS', 'POLICY ENGINE', 'OUTCOME'].map((h, i) => (
              <text key={h} className="lm-col" x={[X.ep, X.ch, X.ae, X.out][i]} y={16} textAnchor="middle">{h}</text>
            ))}

            {/* possible paths (very faint) and the ones that have carried traffic */}
            <g className="lm-links">
              {nodes.map((n, i) =>
                CHANNELS.map((c, j) => (
                  <path key={`${n.id}|${c}`} className={seen.has(`${n.id}|${c}`) ? 'lm-seen' : 'lm-mesh'} d={pathD([X.ep + EP_HALF, epY(i, nodes.length)], [X.ch - CH_HALF, chY(j)])} />
                )),
              )}
              {CHANNELS.map((c, j) => <path key={c} className="lm-flow" d={pathD([X.ch + CH_HALF, chY(j)], [X.ae - AE_R, MID])} />)}
              {OUTCOMES.map(([k, color], i) => <path key={k} className="lm-flow o" style={{ stroke: color }} d={pathD([X.ae + AE_R, MID], [X.out - OUT_HALF, outY(i)])} />)}
            </g>

            {nodes.map((n, i) => (
              <EndpointNode key={n.id} n={n} y={epY(i, nodes.length)} count={counts.ep[n.id] || (n.more ? [...n.ids].reduce((s, id) => s + (counts.ep[id] || 0), 0) : 0)} pulse={pulse[`ep:${n.id}`] || 0} />
            ))}
            {CHANNELS.map((c, j) => <ChannelNode key={c} id={c} y={chY(j)} count={counts.ch[c] || 0} pulse={pulse[`ch:${c}`] || 0} />)}
            <AegisNode pulse={pulse.ae || 0} gid={gid} />
            {OUTCOMES.map(([k, color], i) => <OutcomeNode key={k} k={k} color={color} y={outY(i)} count={counts.out[k] || 0} pulse={pulse[`out:${k}`] || 0} />)}

            {packets.map((p) => (
              <Packet key={p.id} segs={p.segs} color={OUT_COLOR[p.ev.action]} filter={fid} onStage={(s) => onStage(p, s)} onDone={() => onDone(p)} />
            ))}

            {nodes.length === 0 && ready && <text className="lm-empty" x={X.ep} y={MID} textAnchor="middle">No endpoints yet</text>}
          </svg>
          {ready && feed.length === 0 && <p className="ac-note" style={{ margin: '4px 0 0', textAlign: 'center' }}>No incidents yet. New ones will fly across the map as they are detected.</p>}
        </div>

        <div className="ac-card lm-feed">
          <h2 className="ac-h2">Live feed</h2>
          <p className="ac-d">Newest first</p>
          {feed.length === 0 ? (
            <p className="ac-empty" style={{ padding: '18px 4px' }}>Waiting for events…</p>
          ) : (
            <ul>
              {feed.map((e) => (
                <li key={e.id} className="lm-item">
                  <i style={{ background: OUT_COLOR[e.action] }} />
                  <div>
                    <b>{SOURCE_LABELS[e.source] || e.source}</b>
                    <span className={`lm-tag ${e.action}`}>{ACTION_LABELS[e.actionRaw] || ACTION_LABELS[e.action]}</span>
                    <p>{e.summary}</p>
                    <small>{e.host} · {ago(e.at, now)}</small>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}