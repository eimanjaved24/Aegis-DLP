import { useCallback, useEffect, useState } from 'react';
import { useAuth } from '../hooks/useAuth';
import { useEndpoints } from '../hooks/useEndpoints';
import { actUebaEscalation, evaluateUebaEscalations, fetchUebaEscalations } from '../lib/api';

const TONE = { high: 'text-orange-700', critical: 'text-red-700' };
const FILTERS = [['unresolved', 'Unresolved'], ['resolved', 'Resolved'], ['', 'All']];

export default function UebaRiskEscalations() {
  const { role } = useAuth();
  const canAct = role === 'admin' || role === 'super_admin';
  const { endpoints = [] } = useEndpoints();
  const names = new Map(endpoints.map((e) => [e.id, e.display_name || e.hostname]));
  const [status, setStatus] = useState('unresolved');
  const [kind, setKind] = useState('');
  const [level, setLevel] = useState('');
  const [state, setState] = useState({ loading: true });
  const [notes, setNotes] = useState({});
  const [message, setMessage] = useState(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => fetchUebaEscalations(status, { kind, level })
    .then((data) => setState({ data }))
    .catch((e) => setState({ error: e.message })), [status, kind, level]);
  useEffect(() => { setState({ loading: true }); load(); }, [load]);

  const run = async (fn, done) => {
    setBusy(true); setMessage(null);
    try { await fn(); if (done) setMessage({ ok: done }); await load(); } catch (e) { setMessage({ error: e.message }); } finally { setBusy(false); }
  };
  const evaluate = () => run(async () => {
    const r = await evaluateUebaEscalations();
    setMessage({ ok: `Evaluated: ${r.opened} opened, ${r.raised} raised, ${r.lowered} lowered, ${r.recovered} recovered, ${r.unchanged} unchanged, ${r.suppressed || 0} suppressed after a manual resolve.` });
  }, '');

  if (state.loading) return <p className="text-sm text-slate-500">Loading…</p>;
  if (state.error) return <p className="text-sm text-red-600">Failed to load escalations: {state.error}</p>;
  const items = state.data.items;
  return (
    <div className="space-y-3">
      <p className="text-sm text-slate-600">
        A user or device at high or critical risk gets one escalation. It is raised or lowered as the score changes, closes itself when the risk
        drops, and every change is kept in an audit history. Thresholds are set under Risk settings.
      </p>
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1">
          {FILTERS.map(([v, l]) => <option key={l} value={v}>{l}</option>)}
        </select>
        <select aria-label="Entity type" value={kind} onChange={(e) => setKind(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1">
          <option value="">Users and devices</option><option value="user">Users</option><option value="device">Devices</option>
        </select>
        <select aria-label="Level" value={level} onChange={(e) => setLevel(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1">
          <option value="">All levels</option><option value="high">high</option><option value="critical">critical</option>
        </select>
        {canAct && <button type="button" disabled={busy} onClick={evaluate} className="rounded border border-slate-300 px-3 py-1 hover:bg-slate-50 disabled:opacity-50">Evaluate now</button>}
        {message?.ok && <span className="text-green-700">{message.ok}</span>}
        {message?.error && <span className="text-red-600">Failed: {message.error}</span>}
      </div>
      {!items.length ? <p className="text-sm text-slate-500">No escalations for this filter.</p> : (
        <table className="w-full text-left text-sm">
          <thead><tr className="text-xs text-slate-500"><th>Entity</th><th>Level</th><th>Score</th><th>Status</th><th>Opened</th><th>Why</th>{canAct && <th>Action</th>}</tr></thead>
          <tbody>
            {items.map((x) => (
              <tr key={x.id} className="border-t border-slate-100 align-top">
                <td className="py-1">{x.entity_kind}: {x.entity_kind === 'device' ? names.get(x.entity_id) || x.entity_id : x.entity_id}</td>
                <td className={TONE[x.level]}>{x.level}{x.peak_level !== x.level ? ` (peak ${x.peak_level})` : ''}</td>
                <td>{x.score}</td><td>{x.status}{x.resolution ? ` (${x.resolution})` : ''}</td>
                <td>{new Date(x.opened_at).toLocaleString()}</td>
                <td>{(x.reason?.sources || []).join(', ') || '-'}{x.reason?.events ? `, ${x.reason.events} events` : ''}</td>
                {canAct && (
                  <td>
                    {x.status !== 'resolved' && (
                      <div className="flex flex-wrap gap-1">
                        <input aria-label="Note" placeholder="Note" value={notes[x.id] || ''} onChange={(e) => setNotes((n) => ({ ...n, [x.id]: e.target.value }))} className="w-28 rounded-md border border-slate-300 px-1 py-0.5" />
                        {x.status === 'open' && <button type="button" disabled={busy} onClick={() => run(() => actUebaEscalation(x.id, 'acknowledge', notes[x.id]), 'Acknowledged.')} className="rounded border border-slate-300 px-2 hover:bg-slate-50">Acknowledge</button>}
                        <button type="button" disabled={busy} onClick={() => run(() => actUebaEscalation(x.id, 'resolve', notes[x.id]), 'Resolved.')} className="rounded border border-slate-300 px-2 hover:bg-slate-50">Resolve</button>
                      </div>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
