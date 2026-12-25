import { useEffect, useState } from 'react';
import { useEndpoints } from '../hooks/useEndpoints';
import UebaRiskExplain from './UebaRiskExplain';
import { fetchUebaCompositeRisk, fetchUebaDeviceRisk, fetchUebaRanking } from '../lib/api';
import { cachedFirst } from '../lib/cache';

const TONE = { low: 'text-slate-900', medium: 'text-amber-700', high: 'text-orange-700', critical: 'text-red-700' };

function Score({ title, score, level }) {
  const known = score !== null && score !== undefined;
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-3">
      <p className="text-xs text-slate-500">{title}</p>
      <p className={`mt-1 text-2xl font-semibold ${TONE[level] || 'text-slate-400'}`}>{known ? score : 'Insufficient data'}</p>
      {level && <p className="text-xs text-slate-500">{level} risk</p>}
    </div>
  );
}

function Sources({ sources }) {
  if (!sources.length) return <p className="text-sm text-slate-500">No significant events in the last 7 days.</p>;
  return (
    <table className="w-full text-left text-sm">
      <thead><tr className="text-xs text-slate-500"><th>Source</th><th>Activities</th><th>Weighted score</th></tr></thead>
      <tbody>
        {sources.map((s) => (
          <tr key={s.source} className="border-t border-slate-100">
            <td className="py-1">{s.source.replace('_', ' ')}</td><td>{s.activities}</td><td>{Math.round(s.value)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// One lookup (user or device) with its own loading and error state.
function useLookup(fetcher) {
  const [state, setState] = useState({});
  const load = async (id) => {
    if (!id) { setState({}); return; }
    setState({ id, loading: true });
    try {
      const data = await fetcher(id);
      setState((s) => (s.id === id ? { id, data } : s));
    } catch (e) {
      setState((s) => (s.id === id ? { id, error: e.message } : s));
    }
  };
  return [state, load];
}

function Status({ state }) {
  if (state.loading) return <p className="text-sm text-slate-500">Loading…</p>;
  if (state.error) return <p className="text-sm text-red-600">Failed to load risk: {state.error}</p>;
  return null;
}

const SOURCES = ['', 'pii', 'file', 'clipboard', 'print', 'usb', 'browser_upload', 'phishing', 'screenshot', 'bluetooth', 'network', 'application', 'session', 'webcam'];

// Highest-risk users, devices and events. User scores include behaviour unless a source is filtered.
function Ranking({ onUser, onDevice, onExplain, endpoints }) {
  const [kind, setKind] = useState('users');
  const [source, setSource] = useState('');
  const [days, setDays] = useState('7');
  const [state, setState] = useState({ loading: true });
  const [level, setLevel] = useState('');
  const [trend, setTrend] = useState('');
  const [device, setDevice] = useState('');
  const [who, setWho] = useState('');
  useEffect(() => {
    let live = true;
    setState({ loading: true });
    cachedFirst(fetchUebaRanking({ kind, days, limit: '10', ...(source ? { source } : {}), ...(level ? { level } : {}), ...(trend && (kind === 'users' || kind === 'devices') ? { trend } : {}),
      ...(device ? { endpoint_id: device } : {}), ...(who.trim() && kind !== 'devices' ? { user_id: who.trim() } : {}) }), (data) => live && setState({ data }))
      .catch((e) => live && setState({ error: e.message }));
    return () => { live = false; };
  }, [kind, source, days, level, trend, device, who]);
  const items = state.data?.items || [];
  return (
    <section className="space-y-2 md:col-span-2">
      <h3 className="text-sm font-semibold text-slate-900">Highest risk</h3>
      <div className="flex flex-wrap gap-2 text-sm">
        <select aria-label="Ranking type" value={kind} onChange={(e) => setKind(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1">
          <option value="users">Users</option><option value="devices">Devices</option><option value="sessions">Sessions</option><option value="events">Events</option>
        </select>
        <select aria-label="Source" value={source} onChange={(e) => setSource(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1">
          {SOURCES.map((s) => <option key={s} value={s}>{s ? s.replace('_', ' ') : 'All sources'}</option>)}
        </select>
        <select aria-label="Period" value={days} onChange={(e) => setDays(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1">
          <option value="1">Last day</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option>
        </select>
        <select aria-label="Level" value={level} onChange={(e) => setLevel(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1">
          <option value="">All levels</option>{['low', 'medium', 'high', 'critical'].map((l) => <option key={l} value={l}>{l}</option>)}
        </select>
        <select aria-label="Device filter" value={device} onChange={(e) => setDevice(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1">
          <option value="">All devices</option>{endpoints.map((x) => <option key={x.id} value={x.id}>{x.display_name || x.hostname}</option>)}
        </select>
        {(kind === 'users' || kind === 'devices') && (
          <select aria-label="Change" value={trend} onChange={(e) => setTrend(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1">
            <option value="">Any change</option><option value="up">Risk increased</option><option value="down">Risk decreased</option>
          </select>
        )}
        {kind !== 'devices' && <input aria-label="User filter" placeholder="User" value={who} onChange={(e) => setWho(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1" />}
      </div>
      <Status state={state} />
      {!state.loading && !state.error && !items.length && <p className="text-sm text-slate-500">No scored activity for these filters.</p>}
      {state.data?.incidents_truncated && <p className="text-xs text-amber-700">Many open incidents: only the newest 300 groups were used.</p>}
      {state.data?.truncated && <p className="text-xs text-amber-700">Very busy period: only the most recent events were ranked.</p>}
      {items.length > 0 && (
        <table className="w-full text-left text-sm">
          <thead><tr className="text-xs text-slate-500"><th>{{ events: 'Event', users: 'User', devices: 'Device', sessions: 'Session' }[kind]}</th><th>Score</th><th>Level</th>{kind !== 'events' && <th>Since yesterday</th>}<th>{kind === 'events' ? 'When' : 'Sources'}</th></tr></thead>
          <tbody>
            {items.map((i) => {
              const id = kind === 'events' ? `${i.source}:${i.event_id}` : i.id;
              const open = () => {
                if (kind === 'users') onUser(i.id);
                if (kind === 'devices') onDevice(i.id);
                onExplain(kind === 'events' ? { kind, id: i.event_id, source: i.source } : { kind, id: i.id });
              };
              return (
                <tr key={id} className="border-t border-slate-100">
                  <td className="py-1"><button type="button" onClick={open} className="underline">{kind === 'events' ? `${i.source.replace('_', ' ')} · ${i.user_id || 'no user'}` : i.name || i.id}</button></td>
                  <td className={TONE[i.level]}>{i.score}</td><td>{i.level}</td>
                  {kind !== 'events' && <td>{i.change === null ? '—' : i.change > 0 ? `▲ ${i.change}` : i.change < 0 ? `▼ ${-i.change}` : 'no change'}</td>}
                  <td>{kind === 'events' ? new Date(i.occurred_at).toLocaleString() : [...(i.behaviour_score > 0 ? ['behaviour'] : []), ...i.sources].join(', ')}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );
}

export default function UebaRiskScores() {
  const { endpoints = [] } = useEndpoints();
  const [name, setName] = useState('');
  const [user, loadUser] = useLookup(fetchUebaCompositeRisk);
  const [device, loadDevice] = useLookup(fetchUebaDeviceRisk);
  const [explain, setExplain] = useState(null);
  const u = user.data;
  const d = device.data;
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <Ranking endpoints={endpoints} onExplain={setExplain} onUser={(id) => { setName(id); loadUser(id); }} onDevice={loadDevice} />
      {explain && <UebaRiskExplain key={`${explain.kind}/${explain.source || ""}/${explain.id}`} target={explain} onClose={() => setExplain(null)} />}
      <section className="space-y-2">
        <h3 className="text-sm font-semibold text-slate-900">User risk</h3>
        <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); loadUser(name.trim()); }}>
          <input aria-label="User ID" placeholder="User ID" value={name} onChange={(e) => setName(e.target.value)}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
          <button type="submit" className="rounded border border-slate-300 px-3 text-sm hover:bg-slate-50">Show risk</button>
        </form>
        <Status state={user} />
        {u && (
          <>
            <div className="grid grid-cols-2 gap-2">
              <Score title="Behaviour score" score={u.behaviour_score} />
              <Score title="Composite score" score={u.score} level={u.level} />
            </div>
            <Sources sources={u.sources} />
          </>
        )}
      </section>
      <section className="space-y-2">
        <h3 className="text-sm font-semibold text-slate-900">Device risk</h3>
        <select aria-label="Device" value={device.id || ''} onChange={(e) => loadDevice(e.target.value)}
          className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
          <option value="">Choose a device</option>
          {endpoints.map((x) => <option key={x.id} value={x.id}>{x.display_name || x.hostname}</option>)}
        </select>
        <Status state={device} />
        {d && (
          <>
            <Score title="Device score" score={d.score} level={d.level} />
            <Sources sources={d.sources} />
          </>
        )}
      </section>
    </div>
  );
}
