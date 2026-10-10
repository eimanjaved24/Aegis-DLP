import { useState } from 'react';
import { CLIPBOARD_DETECTOR_GROUPS, normalizeAppName } from '../lib/clipboardConfig';

const HANDLING_OPTIONS = [
  { value: 'block', label: 'Block paste' },
  { value: 'log', label: 'Log only' },
  { value: 'ignore', label: 'Ignore' },
];

// One application list (allowed or blocked): executable names as chips.
function AppList({ id, label, hint, apps, onChange }) {
  const [input, setInput] = useState('');
  const [error, setError] = useState(null);

  function add() {
    if (!input.trim()) return;
    const names = input.split(',').map((s) => s.trim()).filter(Boolean);
    const next = [...apps];
    for (const raw of names) {
      const name = normalizeAppName(raw);
      if (!name) {
        setError(`"${raw}" is not an executable name (e.g. chrome.exe).`);
        return;
      }
      if (!next.includes(name)) next.push(name);
    }
    setError(null);
    onChange(next);
    setInput('');
  }

  return (
    <div>
      <label className="mb-1 block text-sm font-medium text-slate-700" htmlFor={id}>{label}</label>
      <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-slate-300 px-2 py-1.5">
        {apps.map((app) => (
          <span key={app} className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700">
            {app}
            <button
              type="button"
              onClick={() => onChange(apps.filter((a) => a !== app))}
              className="text-slate-400 hover:text-slate-700"
              aria-label={`Remove ${app}`}
            >
              ×
            </button>
          </span>
        ))}
        <input
          id={id}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ',') {
              e.preventDefault();
              add();
            } else if (e.key === 'Backspace' && !input && apps.length > 0) {
              onChange(apps.slice(0, -1));
            }
          }}
          onBlur={add}
          placeholder={apps.length === 0 ? 'e.g. slack.exe, then Enter' : 'Add another...'}
          className="min-w-[8rem] flex-1 border-none px-1 py-0.5 text-sm outline-none"
        />
      </div>
      {error ? <p className="mt-1 text-xs text-red-600">{error}</p> : <p className="mt-1 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}

// Clipboard security settings for monitor_clipboard /
// block_sensitive_clipboard. Independent of PII discovery: nothing here
// depends on (or turns on) a pii_discovery policy.
export default function ClipboardSecuritySettings({ type, state, onChange }) {
  const set = (patch) => onChange({ ...state, ...patch });
  const toggleDetector = (value) =>
    set({ detectors: state.detectors.includes(value) ? state.detectors.filter((d) => d !== value) : [...state.detectors, value] });
  const blocking = type === 'block_sensitive_clipboard';

  return (
    <div className="space-y-4 rounded-md border border-slate-200 p-3">
      <div>
        <p className="text-sm font-medium text-slate-700">Clipboard security</p>
        <p className="mt-1 text-xs text-slate-500">
          Clipboard content is checked on the endpoint by the clipboard&apos;s own detectors. This works on its own -- it
          does not need, and does not turn on, a PII discovery policy. Only masked findings, a risk score and the
          decision are reported; clipboard text, file contents and images are never uploaded.
          {blocking
            ? ' Blocking also turns on clipboard monitoring.'
            : ' Paste blocking needs a separate "Block pasting sensitive clipboard data" policy; the paste settings below are used when that policy has none of its own.'}
        </p>
      </div>

      <div className="space-y-3">
        <p className="text-sm font-medium text-slate-700">What to detect, and what to do with it</p>
        {CLIPBOARD_DETECTOR_GROUPS.map((group) => {
          const ignored = state.handling[group.category] === 'ignore';
          return (
            <div key={group.category} className="rounded border border-slate-100 p-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm font-medium text-slate-700">{group.label}</span>
                <select
                  aria-label={`${group.label} handling`}
                  value={state.handling[group.category]}
                  onChange={(e) => set({ handling: { ...state.handling, [group.category]: e.target.value } })}
                  className="rounded-md border border-slate-300 px-2 py-1 text-xs"
                >
                  {HANDLING_OPTIONS.map((o) => (
                    <option key={o.value} value={o.value}>{o.label}</option>
                  ))}
                </select>
              </div>
              <div className={`mt-1 grid gap-1 sm:grid-cols-2 ${ignored ? 'opacity-50' : ''}`}>
                {group.detectors.map((d) => (
                  <label key={d.value} className="flex items-start gap-2 text-xs text-slate-700">
                    <input
                      type="checkbox"
                      disabled={ignored}
                      checked={state.detectors.includes(d.value)}
                      onChange={() => toggleDetector(d.value)}
                      className="mt-0.5"
                    />
                    <span>
                      {d.label}
                      {d.hint && <span className="block text-slate-400">{d.hint}</span>}
                    </span>
                  </label>
                ))}
              </div>
            </div>
          );
        })}
        <p className="text-xs text-slate-400">
          &quot;Block paste&quot; takes effect only while a blocking policy is on; otherwise those findings are logged.
        </p>
      </div>

      <div className="flex flex-wrap gap-4">
        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700" htmlFor="clipboard-min-confidence">Minimum confidence</label>
          <input
            id="clipboard-min-confidence"
            type="number"
            min="0"
            max="1"
            step="0.05"
            value={state.minConfidence}
            onChange={(e) => set({ minConfidence: e.target.value })}
            className="w-28 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
        </div>
        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700" htmlFor="clipboard-min-risk">Minimum risk to report</label>
          <input
            id="clipboard-min-risk"
            type="number"
            min="0"
            max="100"
            step="1"
            value={state.minRisk}
            onChange={(e) => set({ minRisk: e.target.value })}
            className="w-28 rounded-md border border-slate-300 px-2 py-1.5 text-sm"
          />
        </div>
      </div>
      <p className="-mt-2 text-xs text-slate-400">
        Findings below the confidence are dropped (default 0.5). Copies below the risk (0-100) are not reported; blocked
        pastes are always reported.
      </p>

      <div className="space-y-3 border-t border-slate-200 pt-3">
        <p className="text-sm font-medium text-slate-700">Paste destinations</p>
        <div className="space-y-1">
          <label className="flex items-center gap-2 text-sm text-slate-700">
            <input
              type="radio"
              name="clipboard-block-mode"
              checked={state.pasteBlockMode === 'everywhere'}
              onChange={() => set({ pasteBlockMode: 'everywhere' })}
            />
            Block sensitive pastes everywhere except the allowed applications
          </label>
          <label className="flex items-center gap-2 text-sm text-slate-700">
            <input
              type="radio"
              name="clipboard-block-mode"
              checked={state.pasteBlockMode === 'listed_apps_only'}
              onChange={() => set({ pasteBlockMode: 'listed_apps_only' })}
            />
            Block sensitive pastes only into the blocked applications
          </label>
        </div>
        <AppList
          id="clipboard-blocked-apps"
          label="Blocked applications"
          hint="Executable names. A blocked application always wins over the allowed list."
          apps={state.blockedApps}
          onChange={(blockedApps) => set({ blockedApps })}
        />
        <AppList
          id="clipboard-allowed-apps"
          label="Allowed applications"
          hint="Executable names, e.g. code.exe. Pastes into these are logged, not blocked."
          apps={state.allowedApps}
          onChange={(allowedApps) => set({ allowedApps })}
        />
        <div>
          <label className="mb-1 block text-sm font-medium text-slate-700" htmlFor="clipboard-enforcement">Enforcement</label>
          <select
            id="clipboard-enforcement"
            value={state.pasteEnforcement}
            onChange={(e) => set({ pasteEnforcement: e.target.value })}
            className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
          >
            <option value="keyboard_and_clipboard">Keyboard paste + clipboard guard (also menu / right-click paste of plain text)</option>
            <option value="keyboard">Keyboard paste only (Ctrl+V, Ctrl+Shift+V, Shift+Insert)</option>
          </select>
          <p className="mt-1 text-xs text-slate-400">
            Best effort on Windows: drag-and-drop, screenshots, retyping and pastes inside remote sessions cannot be
            intercepted. The clipboard guard covers plain text only.
          </p>
        </div>
        <label className="flex items-center gap-2 text-sm text-slate-700">
          <input type="checkbox" checked={state.includeFileNames} onChange={(e) => set({ includeFileNames: e.target.checked })} />
          Report the names of copied files (otherwise only their count and extensions)
        </label>
      </div>
    </div>
  );
}
