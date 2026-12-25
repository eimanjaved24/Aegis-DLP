import { useEffect, useState } from 'react';
import { useAuth } from '../hooks/useAuth';
import { fetchUebaEventRisk, fetchUebaExplain, saveUebaDeviceContext } from '../lib/api';

const factorText = (f) => `${f.factor.replaceAll('_', ' ')} ${f.multiplier !== undefined ? `×${f.multiplier}` : `+${f.value}`}`;

function Events({ rows }) {
  return (
    <table className="w-full text-left text-sm">
      <thead><tr className="text-xs text-slate-500"><th>Source</th><th>When</th><th>Score</th><th>After decay</th><th>Factors</th><th>Versions</th></tr></thead>
      <tbody>
        {rows.map((e) => (
          <tr key={`${e.source}${e.source_event_id}${e.config_hash}`} className="border-t border-slate-100 align-top">
            <td className="py-1">{e.source.replace('_', ' ')}</td><td>{new Date(e.occurred_at).toLocaleString()}</td>
            <td>{e.score ?? 'n/a'}</td><td>{e.weighted ?? '-'}</td>
            <td>{(e.factors || []).map(factorText).join(', ') || '-'}{e.missing?.length ? ` (missing: ${e.missing.join(', ')})` : ''}</td>
            <td>formula {e.formula_version}, config {e.config_hash.slice(0, 8)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// Plain-language reading of the score (server: lib/ueba/risk/narrative.js),
// shown above the raw evidence it is derived from.
function Narrative({ narrative }) {
  if (!narrative) return null;
  return (
    <div className="rounded-md border border-slate-200 bg-slate-50 p-3">
      <p className="text-sm font-medium text-slate-900">{narrative.headline}</p>
      {narrative.points.length > 0 && (
        <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-slate-700">
          {narrative.points.map((p) => <li key={p}>{p}</li>)}
        </ul>
      )}
    </div>
  );
}

// Importance, owner and department of a device; admins can change them.
function DeviceContext({ id, current, onSaved }) {
  const { role } = useAuth();
  const canEdit = role === 'admin' || role === 'super_admin';
  const [form, setForm] = useState({ criticality: current.criticality || '', owner_name: current.ownership?.owner_name || '', department: current.department || '' });
  const [status, setStatus] = useState(null);
  const set = (k) => (e) => { setForm((f) => ({ ...f, [k]: e.target.value })); setStatus(null); };
  const save = async (e) => {
    e.preventDefault();
    setStatus({ busy: true });
    try {
      const r = await saveUebaDeviceContext(id, form);
      onSaved(r.audited ? null : 'Saved, but not written to the audit log (is migration 0088 applied?).');
    } catch (err) {
      setStatus({ error: err.message });
    }
  };
  const input = 'rounded-md border border-slate-300 px-2 py-1 text-sm';
  return (
    <form onSubmit={save} className="flex flex-wrap items-center gap-2 text-sm text-slate-700">
      <span>Ownership confidence: {current.ownership?.confidence || 'unknown'}.</span>
      {!canEdit ? <span>Importance: {current.criticality || 'not set'}.</span> : (
        <>
          <select aria-label="Device importance" value={form.criticality} onChange={set('criticality')} className={input}>
            <option value="">Importance not set</option>
            {['low', 'medium', 'high', 'critical'].map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
          <input aria-label="Owner account" placeholder="Owner account" maxLength={200} value={form.owner_name} onChange={set('owner_name')} className={input} />
          <input aria-label="Department" placeholder="Department" maxLength={100} value={form.department} onChange={set('department')} className={input} />
          <button type="submit" disabled={status?.busy} className="rounded border border-slate-300 px-3 py-1 hover:bg-slate-50 disabled:opacity-50">Save</button>
          {status?.error && <span className="text-red-600">Not saved: {status.error}</span>}
        </>
      )}
    </form>
  );
}

// Why the selected user, device, session or event has its score.
export default function UebaRiskExplain({ target, onClose }) {
  const { kind, id, source } = target;
  const [state, setState] = useState({ loading: true });
  const [reload, setReload] = useState(0);
  const [notice, setNotice] = useState(null);
  useEffect(() => {
    let live = true;
    setState({ loading: true });
    (kind === 'events' ? fetchUebaEventRisk(source, id) : fetchUebaExplain(kind, id))
      .then((data) => live && setState({ data }))
      .catch((e) => live && setState({ error: e.message }));
    return () => { live = false; };
  }, [kind, id, source, reload]);
  const d = state.data;
  return (
    <section className="space-y-2 rounded-lg border border-slate-200 bg-white p-3 md:col-span-2">
      <div className="flex justify-between">
        <h3 className="text-sm font-semibold text-slate-900">Score explanation</h3>
        <button type="button" onClick={onClose} className="text-sm underline">Close</button>
      </div>
      {state.loading && <p className="text-sm text-slate-500">Loading…</p>}
      {state.error && <p className="text-sm text-red-600">Failed to load: {state.error}</p>}
      {d && <Narrative narrative={d.narrative} />}
      {d && kind === 'events' && <Events rows={d.records} />}
      {d && kind !== 'events' && (
        <>
          <p className="text-sm text-slate-700">
            Score {d.current.score ?? 'insufficient data'}{d.current.level ? ` (${d.current.level})` : ''}
            {d.previous_score !== null ? `, 24 hours ago ${d.previous_score}` : ''}.
            Formula version {d.current.formula_version}, settings version {d.current.settings_version || 'defaults'}, config {d.current.config_hash.slice(0, 8)}.
          </p>
          {kind === 'devices' && <DeviceContext id={id} current={d.current} onSaved={(n) => { setNotice(n); setReload((x) => x + 1); }} />}
          {notice && <p className="text-sm text-amber-700">{notice}</p>}
          {d.behaviour && (
            <p className="text-sm text-slate-700">
              Behaviour: {d.behaviour.score ?? 'insufficient data'} from {d.behaviour.flagged} flagged of {d.behaviour.classified} classified observations (see the Anomalies tab).
            </p>
          )}
          {d.incidents.length > 0 && (
            <ul className="list-disc pl-5 text-sm text-slate-700">
              {d.incidents.map((i) => (
                <li key={i.id}>Related incident ({i.severity}, {i.status}): {i.summary}. {i.counted ? `Counts as ${i.score} before decay, in place of its ${i.events} scored event(s).` : 'Not counted: its events score higher one by one.'}</li>
              ))}
            </ul>
          )}
          {d.events.length ? <Events rows={d.events} /> : <p className="text-sm text-slate-500">No contributing events.</p>}
          <p className="text-xs text-slate-500">
            Current source weights: {Object.entries(d.source_weights).map(([s, w]) => `${s.replace('_', ' ')} ${w}`).join(', ') || '-'}.{kind === 'sessions' ? ' Incidents are not part of session scores.' : d.incidents_included ? '' : ' Correlated incidents are not counted (off in Risk settings).'}
            {d.incidents_truncated && ' Only the newest 300 groups of open incidents were used.'}
          </p>
          <p className="text-xs text-slate-500">
            {!d.history.available ? 'Score history is not available (migration 0069 not applied).'
              : d.history.items.length ? `History: ${d.history.items.map((h) => `${h.score} (${new Date(h.recorded_at).toLocaleDateString()})`).join(', ')}`
                : 'No stored history yet. It is recorded when escalations are evaluated.'}
          </p>
        </>
      )}
    </section>
  );
}
