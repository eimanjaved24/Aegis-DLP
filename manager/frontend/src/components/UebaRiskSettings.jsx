import { useEffect, useState } from 'react';
import { useAuth } from '../hooks/useAuth';
import { fetchUebaRiskSettings, saveUebaRiskSettings } from '../lib/api';

const GROUPS = [['user', 'User risk'], ['device', 'Device risk'], ['session', 'Session risk']];
const LEVELS = ['medium', 'high', 'critical'];

// Sets obj[a][b] = v on a copy.
const setIn = (obj, path, v) => {
  const [a, b] = path.split('.');
  return { ...obj, [a]: { ...(obj[a] || {}), [b]: v } };
};

function Field({ label, path, edits, current, onChange }) {
  return (
    <label className="flex items-center justify-between gap-2 text-sm">
      <span className="text-slate-700">{label}</span>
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

  const load = () => fetchUebaRiskSettings().then((data) => setState({ data })).catch((e) => setState({ error: e.message }));
  useEffect(() => { load(); }, []);

  if (state.loading) return <p className="text-sm text-slate-500">Loading…</p>;
  if (state.error) return <p className="text-sm text-red-600">Failed to load risk settings: {state.error}</p>;
  const { data } = state;
  const eff = data.effective;
  const changed = Object.keys(edits).filter((p) => edits[p] !== '' && Number(edits[p]) !== Number(p.split('.').reduce((o, k) => o[k], { ...eff, event: { ...eff.event, ...Object.fromEntries(Object.entries(eff.event.sourceWeights).map(([k, v]) => [`w_${k}`, v])) } })));

  const onChange = (path, v) => { setEdits((e) => ({ ...e, [path]: v })); setMessage(null); };
  const save = async () => {
    let next = JSON.parse(JSON.stringify(data.settings || {}));
    for (const path of Object.keys(edits)) {
      if (edits[path] === '') continue;
      const value = Number(edits[path]);
      if (path.startsWith('event.w_')) {
        next = { ...next, event: { ...(next.event || {}), sourceWeights: { ...(next.event?.sourceWeights || {}), [path.slice(8)]: value } } };
      } else next = setIn(next, path, value);
    }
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
            {LEVELS.map((l) => <Field key={l} label={`${title} ${l}`} path={`${g}.${l}`} edits={edits} current={eff[g][l]} onChange={onChange} />)}
          </section>
        ))}
      </div>
      <section className="space-y-2 rounded-lg border border-slate-200 bg-white p-3">
        <h3 className="text-sm font-semibold text-slate-900">Source weights (0.5 to 1.25)</h3>
        <div className="grid gap-x-6 gap-y-1 md:grid-cols-3">
          {Object.entries(eff.event.sourceWeights).map(([s, w]) => (
            <Field key={s} label={`${s.replace('_', ' ')} weight`} path={`event.w_${s}`} edits={edits} current={w} onChange={onChange} />
          ))}
        </div>
      </section>
      {canEdit ? (
        <div className="flex flex-wrap items-center gap-2">
          <input aria-label="Reason for change" placeholder="Reason for change" value={note} onChange={(e) => setNote(e.target.value)}
            className="w-72 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
          <button type="button" disabled={saving || !changed.length} onClick={save}
            className="rounded border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-50 disabled:opacity-50">Save new version</button>
          {message?.ok && <span className="text-sm text-green-700">{message.ok}</span>}
          {message?.error && <span className="text-sm text-red-600">Not saved: {message.error}</span>}
        </div>
      ) : <p className="text-sm text-slate-500">Only admins can change risk settings.</p>}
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
