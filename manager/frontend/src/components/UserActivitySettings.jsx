import { UA_PRIVACY_NOTE } from '../lib/uebaView';

function Check({ checked, onChange, label, hint }) {
  return (
    <label className="flex items-start gap-2 text-sm text-slate-700">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} className="mt-0.5" />
      <span>
        {label}
        {hint && <span className="block text-xs text-slate-400">{hint}</span>}
      </span>
    </label>
  );
}

// monitor_user_activity settings (migration 0058). State from
// userActivityFormState; saved through buildUserActivityConfig.
export default function UserActivitySettings({ state, onChange }) {
  const set = (key) => (value) => onChange({ ...state, [key]: value });
  return (
    <div className="space-y-3 rounded-md border border-slate-200 bg-slate-50 p-3">
      <p className="text-xs text-slate-500">{UA_PRIVACY_NOTE}</p>
      <Check checked={state.track_sessions} onChange={set('track_sessions')} label="Windows sessions"
        hint="Logon, logoff, lock, unlock, disconnect and reconnect, from Windows itself." />
      <Check checked={state.track_idle} onChange={set('track_idle')} label="Idle time"
        hint="When input stops for longer than the idle threshold (only the time of the last input is read)." />
      <Check checked={state.track_applications} onChange={set('track_applications')} label="Application usage"
        hint="Foreground time per application and hour (executable name; never window titles)." />
      <Check checked={state.record_publisher} onChange={set('record_publisher')} label="Record the application's publisher" />
      <Check checked={state.record_executable_path} onChange={set('record_executable_path')} label="Record the executable path"
        hint="Off by default: a path can contain a user name." />
      <div className="flex flex-wrap gap-4">
        <label className="text-xs font-medium text-slate-700">
          Idle threshold (seconds, 60-7200)
          <input type="number" min={60} max={7200} value={state.idle_threshold_seconds}
            onChange={(e) => set('idle_threshold_seconds')(e.target.value)}
            className="mt-1 block w-32 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
        </label>
        <label className="text-xs font-medium text-slate-700">
          Sample interval (seconds, 5-300)
          <input type="number" min={5} max={300} value={state.sample_interval_seconds}
            onChange={(e) => set('sample_interval_seconds')(e.target.value)}
            className="mt-1 block w-32 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
        </label>
      </div>
      <label className="block text-xs font-medium text-slate-700">
        Excluded users (DOMAIN\user, one per line): nothing is recorded for them
        <textarea value={state.excluded_users} onChange={(e) => set('excluded_users')(e.target.value)} rows={3}
          className="mt-1 block w-full rounded-md border border-slate-300 px-2 py-1.5 font-mono text-sm" />
      </label>
    </div>
  );
}
