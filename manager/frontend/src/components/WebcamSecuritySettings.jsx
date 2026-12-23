import { WC_NUMBER_FIELDS, WC_PRIVACY_NOTE } from '../lib/webcamConfig';

const INPUT = 'mt-1 block rounded-md border border-slate-300 px-2 py-1.5 text-sm';

// monitor_webcam settings (migration 0067). State from webcamFormState; saved
// through buildWebcamConfig. There is no enforcing mode to choose.
export default function WebcamSecuritySettings({ state, onChange }) {
  const set = (key, value) => onChange({ ...state, [key]: value });
  return (
    <div className="space-y-3 rounded-md border border-slate-200 bg-slate-50 p-3">
      <p className="text-xs text-slate-500">{WC_PRIVACY_NOTE}</p>
      <div className="flex flex-wrap gap-4">
        {WC_NUMBER_FIELDS.map((f) => (
          <label key={f.key} className="text-xs font-medium text-slate-700">
            {f.label} ({f.min}-{f.max})
            <input type="number" min={f.min} max={f.max} value={state[f.key]} onChange={(e) => set(f.key, e.target.value)} className={`${INPUT} w-32`} />
          </label>
        ))}
        <label className="text-xs font-medium text-slate-700">
          Confidence threshold (0.1-0.95)
          <input type="number" min={0.1} max={0.95} step={0.05} value={state.confidence_threshold} placeholder="model default"
            onChange={(e) => set('confidence_threshold', e.target.value)} className={`${INPUT} w-36`} />
        </label>
      </div>
      <div className="flex flex-wrap items-center gap-4 text-sm text-slate-700">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={state.raise_incidents} onChange={(e) => set('raise_incidents', e.target.checked)} />
          Raise an incident and alert for a detection
        </label>
        <label className="flex items-center gap-2 text-xs font-medium">
          Alert severity
          <select value={state.incident_severity} disabled={!state.raise_incidents} onChange={(e) => set('incident_severity', e.target.value)}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm disabled:opacity-50">
            <option value="info">Info</option>
            <option value="warning">Warning</option>
            <option value="critical">Critical</option>
          </select>
        </label>
      </div>
      {[['monitored_users', 'Only these users (one per line; empty = everyone)'], ['excluded_users', 'Never these users (one per line)']].map(([key, text]) => (
        <label key={key} className="block text-xs font-medium text-slate-700">
          {text}
          <textarea value={state[key]} onChange={(e) => set(key, e.target.value)} rows={2} className={`${INPUT} w-full font-mono`} />
        </label>
      ))}
    </div>
  );
}
