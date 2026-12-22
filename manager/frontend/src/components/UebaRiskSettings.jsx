import { useEffect, useState } from 'react';
import { useAuth } from '../hooks/useAuth';
import { fetchUebaRiskMetrics, fetchUebaRiskSettings, previewUebaRiskSettings, saveUebaRiskSettings } from '../lib/api';

const GROUPS = [['user', 'User risk'], ['device', 'Device risk'], ['session', 'Session risk']];
const LEVELS = ['medium', 'high', 'critical'];

// Paths are "group.key" or "group.sub.key".
const getIn = (obj, path) => path.split('.').reduce((o, k) => o?.[k], obj);
const setIn = (obj, [k, ...rest], v) => ({ ...obj, [k]: rest.length ? setIn(obj?.[k] || {}, rest, v) : v });

const AGGREGATION = [['windowDays', 'Window (days)'], ['halfLifeDays', 'Decay half-life (days)'], ['minEventScore', 'Minimum event score'],
  ['repeatStep', 'Repeat increase'], ['repeatMax', 'Repeat cap'], ['sourceBoost', 'Other sources share'], ['partBoost', 'Other parts share']];
const EVENT_GROUPS = [['severityPoints', 'Severity points'], ['sensitivity', 'Sensitivity multipliers'], ['confidence', 'Confidence multipliers'],
  ['bonus', 'Bonuses'], ['levels', 'Event thresholds']];

function Field({ label, path, edits, current, fallback, onChange }) {
  return (
    <label className="flex items-center justify-between gap-2 text-sm">
      <span className="text-slate-700">{label}{fallback !== undefined && <span className="ml-1 text-xs text-slate-400">default {fallback}</span>}</span>
      <input type="number" step="any" aria-label={label} value={edits[path] ?? current}
        onChange={(e) => onChange(path, e.target.value)} className="w-24 rounded-md border border-slate-300 px-2 py-1 text-right" />
    </label>
  );
}

export default function UebaRiskSettings() {
  const { role } = useAuth();
  const canEdit = role === 'admin' || role === 'super_admin';
  const [state, setState] = useState({ loading: true });
  const [edits, setEdits] = useState({});
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState(null);
  const [preview, setPreview] = useState(null);
  const [metrics, setMetrics] = useState(null);

  const load = () => fetchUebaRiskSettings().then((data) => setState({ data })).catch((e) => setState({ error: e.message }));
  useEffect(() => { load(); fetchUebaRiskMetrics().then(setMetrics).catch(() => {}); }, []);

  if (state.loading) return <p className="text-sm text-slate-500">Loading…</p>;
  if (state.error) return <p className="text-sm text-red-600">Failed to load risk settings: {state.error}</p>;
  const { data } = state;
  const eff = data.effective;
  const changed = Object.keys(edits).filter((p) => edits[p] !== '' && Number(edits[p]) !== Number(getIn(eff, p)));
  const field = (label, path) => <Field key={path} label={label} path={path} edits={edits} current={getIn(eff, path)} fallback={getIn(data.defaults, path)} onChange={onChange} />;
  const proposed = () => changed.reduce((next, path) => setIn(next, path.split('.'), Number(edits[path])), data.settings || {});

  const onChange = (path, v) => { setEdits((e) => ({ ...e, [path]: v })); setMessage(null); setPreview(null); };
  const runPreview = async () => {
    try { setPreview(await previewUebaRiskSettings(proposed())); } catch (e) { setMessage({ error: e.message }); }
  };
  const save = async () => {
    const next = proposed();
    setSaving(true);
    try {
      await saveUebaRiskSettings(next, note.trim() || undefined);
      setEdits({}); setNote(''); setMessage({ ok: 'Saved as a new version.' });
      await load();
    } catch (e) {
      setMessage({ error: e.message });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-600">
        Active version {data.version || 'defaults'}. Every change is saved as a new version with who and when; earlier scores keep the
        settings they were calculated with. Changes apply within about 30 seconds.
      </p>
      <div className="grid gap-4 md:grid-cols-3">
        {GROUPS.map(([g, title]) => (
          <section key={g} className="space-y-2 rounded-lg border border-slate-200 bg-white p-3">
            <h3 className="text-sm font-semibold text-slate-900">{title} thresholds</h3>
            {LEVELS.map((l) => field(`${title} ${l}`, `${g}.${l}`))}
            <h3 className="text-sm font-semibold text-slate-900">Window, decay and caps</h3>
            {AGGREGATION.map(([k, label]) => field(label, `${g}.${k}`))}
          </section>
        ))}
      </div>
      <section className="space-y-2 rounded-lg border border-slate-200 bg-white p-3">
        <h3 className="text-sm font-semibold text-slate-900">Source weights (0.5 to 1.25)</h3>
        <div className="grid gap-x-6 gap-y-1 md:grid-cols-3">
          {Object.keys(eff.event.sourceWeights).map((s) => field(`${s.replace('_', ' ')} weight`, `event.sourceWeights.${s}`))}
        </div>
      </section>
      <div className="grid gap-4 md:grid-cols-3">
        {EVENT_GROUPS.filter(([g]) => eff.event[g]).map(([g, title]) => (
          <section key={g} className="space-y-2 rounded-lg border border-slate-200 bg-white p-3">
            <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
            {Object.keys(eff.event[g]).map((k) => field(k, `event.${g}.${k}`))}
          </section>
        ))}
      </div>
      {canEdit ? (
        <div className="flex flex-wrap items-center gap-2">
          <input aria-label="Reason for change" placeholder="Reason for change" value={note} onChange={(e) => setNote(e.target.value)}
            className="w-72 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
          <button type="button" disabled={saving || !changed.length} onClick={save}
            className="rounded border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-50 disabled:opacity-50">Save new version</button>
          <button type="button" disabled={!changed.length} onClick={runPreview}
            className="rounded border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-50 disabled:opacity-50">Preview impact</button>
          {message?.ok && <span className="text-sm text-green-700">{message.ok}</span>}
          {message?.error && <span className="text-sm text-red-600">Not saved: {message.error}</span>}
        </div>
      ) : <p className="text-sm text-slate-500">Only admins can change risk settings.</p>}
      {preview && (
        <div className="text-sm text-slate-700">
          {!preview.changes.length && <p>No current user or device score would change.</p>}
          {preview.changes.map((c) => (
            <p key={`${c.kind}${c.id}`}>{c.name}: {c.from ? `${c.from.score} ${c.from.level}` : 'none'} → {c.to ? `${c.to.score} ${c.to.level}` : 'none'}</p>
          ))}
          <p className="text-xs text-slate-500">Event scoring settings apply only to events scored after saving.</p>
        </div>
      )}
      {metrics && (
        <p className="text-xs text-slate-500">
          Scoring since server start: {metrics.events_scored} events, {metrics.duplicates} duplicates, {metrics.failed_batches} failed batches, slowest {metrics.max_latency_ms} ms.
        </p>
      )}
      <section>
        <h3 className="mb-1 text-sm font-semibold text-slate-900">History</h3>
        {!data.versions.length ? <p className="text-sm text-slate-500">No changes yet: the built-in defaults are active.</p> : (
          <table className="w-full text-left text-sm">
            <thead><tr className="text-xs text-slate-500"><th>Version</th><th>Saved</th><th>By</th><th>Reason</th></tr></thead>
            <tbody>
              {data.versions.map((v) => (
                <tr key={v.version} className="border-t border-slate-100">
                  <td className="py-1">{v.version}</td><td>{new Date(v.created_at).toLocaleString()}</td>
                  <td>{v.created_by || '-'}</td><td>{v.note || '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
