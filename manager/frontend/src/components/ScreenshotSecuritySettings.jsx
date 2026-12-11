import { useState } from 'react';
import { normalizeScreenshotRule, RULE_HINT, SS_APP_OPTIONS, SS_SHORTCUT_OPTIONS } from '../lib/screenshotConfig';

function ListInput({ id, label, values, onChange, check, hint, placeholder, split = /[\s,]+/ }) {
  const [input, setInput] = useState('');
  const [error, setError] = useState(null);

  function add() {
    if (!input.trim()) return;
    const next = [...values];
    for (const raw of input.split(split).map((s) => s.trim()).filter(Boolean)) {
      const v = check(raw);
      if (!v) {
        setError(`"${raw}" is not valid. ${hint}`);
        return;
      }
      if (!next.some((x) => x.toLowerCase() === v.toLowerCase())) next.push(v);
    }
    setError(null);
    onChange(next);
    setInput('');
  }

  return (
    <div>
      <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor={id}>{label}</label>
      <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-slate-300 px-2 py-1.5">
        {values.map((v) => (
          <span key={v} className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
            {v}
            <button type="button" onClick={() => onChange(values.filter((x) => x !== v))} className="text-slate-400 hover:text-slate-700" aria-label={`Remove ${v}`}>
              ×
            </button>
          </span>
        ))}
        <input
          id={id}
          value={input}
          onChange={(e) => {
            setInput(e.target.value);
            setError(null);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault();
              add();
            }
          }}
          onBlur={add}
          placeholder={values.length === 0 ? placeholder : 'Add another...'}
          className="min-w-[10rem] flex-1 border-none px-1 py-0.5 text-sm outline-none"
        />
      </div>
      {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
    </div>
  );
}

function Check({ checked, onChange, label, hint, disabled }) {
  return (
    <label className={`flex items-start gap-2 text-xs ${disabled ? 'text-slate-400' : 'text-slate-700'}`}>
      <input type="checkbox" className="mt-0.5" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span>
        {label}
        {hint && <span className="block text-slate-400">{hint}</span>}
      </span>
    </label>
  );
}

function Section({ title, children }) {
  return (
    <fieldset className="space-y-2 rounded-md border border-slate-200 p-3">
      <legend className="px-1 text-xs font-semibold text-slate-700">{title}</legend>
      {children}
    </fieldset>
  );
}

const toggle = (list, value, on) => (on ? [...new Set([...list, value])] : list.filter((x) => x !== value));
const text = (max) => (raw) => (raw.length >= 1 && raw.length <= max ? raw : null);

export default function ScreenshotSecuritySettings({ type, state, onChange }) {
  const isBlock = type === 'block_screenshots';
  const set = (patch) => onChange({ ...state, ...patch });

  return (
    <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-3">
      <p className="text-xs text-slate-500">
        {isBlock
          ? 'Detects screenshots and, only where you turn it on below, tries to stop them. Suppressing a shortcut is best effort and never reported as confirmed; '
            + 'no setting prevents every screenshot (phones, elevated windows and other capture paths remain).'
          : 'Detection only: records capture shortcuts, screenshot tools and clipboard images, and correlates them. Nothing is blocked. '
            + 'Images, clipboard text and window titles never leave the endpoint.'}
      </p>

      <Section title="Capture shortcuts">
        <div className="grid gap-1 sm:grid-cols-2">
          {SS_SHORTCUT_OPTIONS.map((o) => (
            <div key={o.value} className="flex items-center justify-between gap-2 rounded px-1 py-0.5">
              <Check
                label={`Detect ${o.label}`}
                checked={state.detectShortcuts.includes(o.value)}
                onChange={(on) => set({
                  detectShortcuts: toggle(state.detectShortcuts, o.value, on),
                  blockShortcuts: on ? state.blockShortcuts : state.blockShortcuts.filter((x) => x !== o.value),
                })}
              />
              {isBlock && (
                <Check
                  label="Suppress"
                  disabled={!state.detectShortcuts.includes(o.value)}
                  checked={state.blockShortcuts.includes(o.value)}
                  onChange={(on) => set({ blockShortcuts: toggle(state.blockShortcuts, o.value, on) })}
                />
              )}
            </div>
          ))}
        </div>
        <Check label="Alert on every shortcut use" checked={state.alertOnShortcut} onChange={(v) => set({ alertOnShortcut: v })}
          hint="Off: shortcuts are recorded, and alert only when correlated with a capture." />
      </Section>

      <Section title="Screenshot applications">
        <Check label="Monitor screenshot applications" checked={state.monitorApplications} onChange={(v) => set({ monitorApplications: v })}
          hint={`Recognized by version information, signature and hash, not by name alone: ${SS_APP_OPTIONS.map((a) => a.label).join(', ')}. A launch is not treated as a screenshot.`} />
        <Check label="Alert when one starts" checked={state.alertOnApplicationLaunch} disabled={!state.monitorApplications}
          onChange={(v) => set({ alertOnApplicationLaunch: v })} />
        <ListInput id="ss-allowed" label="Allowed applications" values={state.allowedApplications} onChange={(v) => set({ allowedApplications: v })}
          check={normalizeScreenshotRule} hint={RULE_HINT} placeholder="app:snipping_tool" />
        <ListInput id="ss-blocked" label={isBlock ? 'Blocked applications (reported, not terminated)' : 'Blocked applications (recorded as "would block")'}
          values={state.blockedApplications} onChange={(v) => set({ blockedApplications: v })}
          check={normalizeScreenshotRule} hint={RULE_HINT} placeholder="app:sharex" />
      </Section>

      <Section title="Clipboard images">
        <Check label="Detect images placed on the clipboard" checked={state.clipboardImageDetection} onChange={(v) => set({ clipboardImageDetection: v })}
          hint="Only the format and dimensions are recorded." />
        {isBlock && (
          <label className="flex items-center gap-2 text-xs text-slate-700">
            When a screenshot is detected:
            <select value={state.clipboardImageAction} disabled={!state.clipboardImageDetection}
              onChange={(e) => set({ clipboardImageAction: e.target.value })} className="rounded-md border border-slate-300 px-2 py-1 text-xs">
              <option value="log">Record it (default)</option>
              <option value="clear">Remove it from the clipboard</option>
            </select>
          </label>
        )}
        <label className="flex items-center gap-2 text-xs text-slate-700" htmlFor="ss-window">
          Correlation window
          <input id="ss-window" type="number" min={1} max={30} step={1} value={state.correlationWindowSeconds}
            onChange={(e) => set({ correlationWindowSeconds: e.target.value })} className="w-20 rounded-md border border-slate-300 px-2 py-1 text-xs" />
          seconds (shortcut or tool, then image)
        </label>
      </Section>

      <Section title="Sensitive screen content">
        <Check label="Classify what was on screen" checked={state.sensitiveScreenDetection} onChange={(v) => set({ sensitiveScreenDetection: v })}
          hint="Requires an OCR engine, which this agent version does not include: events will report sensitivity as unavailable." />
        {state.sensitiveScreenDetection && (
          <ListInput id="ss-keywords" label="Confidential keywords" values={state.confidentialKeywords} onChange={(v) => set({ confidentialKeywords: v })}
            check={text(64)} hint="1-64 characters each; separate with commas." placeholder="confidential" split={/,/} />
        )}
      </Section>

      <Section title="Alerts and exclusions">
        <Check label="Raise alerts" checked={state.alertsEnabled} onChange={(v) => set({ alertsEnabled: v })}
          hint="Enforcement failures always alert." />
        <label className="flex items-center gap-2 text-xs text-slate-700">
          Alert on screenshots with at least
          <select value={state.alertMinConfidence} onChange={(e) => set({ alertMinConfidence: e.target.value })} className="rounded-md border border-slate-300 px-2 py-1 text-xs">
            <option value="low">low</option>
            <option value="medium">medium</option>
            <option value="high">high</option>
          </select>
          confidence
        </label>
        <ListInput id="ss-excluded" label="Excluded users (nothing is recorded or enforced for them)" values={state.excludedUsers}
          onChange={(v) => set({ excludedUsers: v })} check={text(256)} hint="1-256 characters." placeholder={'DOMAIN\\user or user'} />
      </Section>
    </div>
  );
}
