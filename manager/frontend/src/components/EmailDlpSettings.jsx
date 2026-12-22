import { ED_DETECTION_LABELS, ED_HOW_IT_WORKS } from '../lib/emailDlpConfig';

const INPUT = 'mt-1 block rounded-md border border-slate-300 px-2 py-1.5 text-sm';

// email_dlp settings (migration 0074). State from emailDlpFormState; saved
// through buildEmailDlpConfig.
export default function EmailDlpSettings({ state, onChange }) {
  const set = (key, value) => onChange({ ...state, [key]: value });
  const toggleType = (t, on) => set('detection_types', on ? [...state.detection_types, t] : state.detection_types.filter((x) => x !== t));
  return (
    <div className="space-y-3 rounded-md border border-slate-200 bg-slate-50 p-3">
      <p className="text-xs text-slate-500">{ED_HOW_IT_WORKS}</p>
      <label className="block text-xs font-medium text-slate-700">
        When sensitive data goes to an untrusted domain
        <select value={state.action} onChange={(e) => set('action', e.target.value)} className={`${INPUT} w-full max-w-md`}>
          <option value="quarantine">Quarantine the message (held, never deleted)</option>
          <option value="alert">Send it, but raise an alert</option>
        </select>
      </label>
      <fieldset>
        <legend className="text-xs font-medium text-slate-700">Sensitive data to look for</legend>
        <div className="mt-1 grid grid-cols-2 gap-1 text-sm text-slate-700 sm:grid-cols-4">
          {Object.entries(ED_DETECTION_LABELS).map(([t, label]) => (
            <label key={t} className="flex items-center gap-2">
              <input type="checkbox" checked={state.detection_types.includes(t)} onChange={(e) => toggleType(t, e.target.checked)} />
              {label}
            </label>
          ))}
        </div>
      </fieldset>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block text-xs font-medium text-slate-700">
          Internal domains (your own; one per line)
          <textarea value={state.internal_domains} onChange={(e) => set('internal_domains', e.target.value)} rows={2}
            placeholder="corp.example" className={`${INPUT} w-full font-mono`} />
        </label>
        <label className="block text-xs font-medium text-slate-700">
          Trusted external domains (partners; one per line)
          <textarea value={state.trusted_domains} onChange={(e) => set('trusted_domains', e.target.value)} rows={2}
            placeholder="partner.example" className={`${INPUT} w-full font-mono`} />
        </label>
      </div>
      <div className="flex flex-wrap items-end gap-4">
        <label className="text-xs font-medium text-slate-700">
          Learn a domain as trusted after this many clean messages (0 = off)
          <input type="number" min={0} max={100} value={state.learn_trusted_after}
            onChange={(e) => set('learn_trusted_after', e.target.value)} className={`${INPUT} w-28`} />
        </label>
        <label className="text-xs font-medium text-slate-700">
          Minimum detection confidence (0-1)
          <input type="number" min={0} max={1} step={0.05} value={state.min_confidence}
            onChange={(e) => set('min_confidence', e.target.value)} className={`${INPUT} w-28`} />
        </label>
        <label className="text-xs font-medium text-slate-700">
          Alert severity
          <select value={state.incident_severity} onChange={(e) => set('incident_severity', e.target.value)} className={`${INPUT} w-48`}>
            <option value="">Default (critical if quarantined)</option>
            <option value="info">Info</option>
            <option value="warning">Warning</option>
            <option value="critical">Critical</option>
          </select>
        </label>
      </div>
      <label className="flex items-center gap-2 text-sm text-slate-700">
        <input type="checkbox" checked={state.notify_sender} onChange={(e) => set('notify_sender', e.target.checked)} />
        Tell the sender by email when their message is held or flagged
      </label>
    </div>
  );
}
