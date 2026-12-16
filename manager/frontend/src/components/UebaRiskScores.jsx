import { useState } from 'react';
import { useEndpoints } from '../hooks/useEndpoints';
import { fetchUebaCompositeRisk, fetchUebaDeviceRisk } from '../lib/api';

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

export default function UebaRiskScores() {
  const { endpoints = [] } = useEndpoints();
  const [name, setName] = useState('');
  const [user, loadUser] = useLookup(fetchUebaCompositeRisk);
  const [device, loadDevice] = useLookup(fetchUebaDeviceRisk);
  const u = user.data;
  const d = device.data;
  return (
    <div className="grid gap-4 md:grid-cols-2">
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
