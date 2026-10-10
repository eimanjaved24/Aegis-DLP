import { useState } from 'react';
import { APP_RULES_UNSUPPORTED, NORMALIZERS, PRINT_DESTINATIONS, PRINT_DETECTOR_GROUPS, effectiveInspect } from '../lib/printConfig';

const ACTION_OPTIONS = [
  { value: 'allow', label: 'Allow (log)' },
  { value: 'block', label: 'Block' },
];

// A rule list (printers / users) as chips; entries are normalized
// and checked as they are typed.
function RuleList({ id, label, hint, field, values, onChange }) {
  const [input, setInput] = useState('');
  const [error, setError] = useState(null);
  const normalize = NORMALIZERS[field];

  function add() {
    if (!input.trim()) return;
    const next = [...values];
    for (const raw of input.split(',').map((s) => s.trim()).filter(Boolean)) {
      const v = normalize(raw);
      if (!v) {
        setError(`"${raw}" is not a valid entry.`);
        return;
      }
      if (!next.includes(v)) next.push(v);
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
          <span key={v} className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 text-xs font-medium text-slate-700">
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
            if (e.key === 'Enter' || e.key === ',') {
              e.preventDefault();
              add();
            } else if (e.key === 'Backspace' && !input && values.length > 0) {
              onChange(values.slice(0, -1));
            }
          }}
          onBlur={add}
          placeholder={values.length === 0 ? 'Type, then Enter' : 'Add another...'}
          className="min-w-[8rem] flex-1 border-none px-1 py-0.5 text-sm outline-none"
        />
      </div>
      {error ? <p className="mt-1 text-xs text-red-600">{error}</p> : hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}

function NumberField({ id, label, value, onChange, min, max, step }) {
  return (
    <div>
      <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor={id}>{label}</label>
      <input id={id} type="number" min={min} max={max} step={step} value={value} onChange={(e) => onChange(e.target.value)}
        className="w-28 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
    </div>
  );
}

function ActionSelect({ id, label, hint, value, onChange }) {
  return (
    <div>
      <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1 text-xs">
        {ACTION_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
      </select>
      {hint && <p className="mt-0.5 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}

// Print security settings for monitor_printing / block_sensitive_printing.
// Monitoring (seeing jobs), inspection (reading spool content) and
// enforcement (deleting jobs) are separate: this form edits print_config;
// enforcement only happens on a block_sensitive_printing policy.
export default function PrintSecuritySettings({ type, state, onChange }) {
  const set = (patch) => onChange({ ...state, ...patch });
  const blocking = type === 'block_sensitive_printing';
  const inspecting = effectiveInspect(state, blocking);
  const toggle = (key, value) => set({ [key]: state[key].includes(value) ? state[key].filter((v) => v !== value) : [...state[key], value] });

  return (
    <div className="space-y-4 rounded-md border border-slate-200 p-3">
      <div>
        <p className="text-sm font-medium text-slate-700">Print security</p>
        <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs text-slate-500">
          <li><strong>Monitoring</strong> ({'"'}Print monitoring{'"'} policy): every print job is logged -- printer, destination, user, document title and size. Nothing is paused or deleted.</li>
          <li><strong>Inspection</strong> (below): the agent reads the job{"'"}s spool data on the endpoint and reports masked findings and a risk score. Document text is never uploaded.</li>
          <li><strong>Enforcement</strong> ({'"'}Block sensitive printing{'"'} policy): each job is decided by the rules and actions below; blocked jobs are deleted from the queue.</li>
        </ul>
        <p className="mt-1 text-xs text-amber-700">
          Windows limitation: jobs are caught after they are spooled. The agent pauses a job on arrival, but a small job
          may already be printing; such jobs are reported as {'"'}block attempted -- may have printed{'"'}, never as blocked.
          {blocking ? '' : ' These settings take effect for blocking only through a "Block sensitive printing" policy (whose settings win where both set one).'}
        </p>
      </div>

      <label className="flex items-start gap-2 text-sm text-slate-700">
        <input type="checkbox" className="mt-0.5" checked={inspecting} onChange={(e) => set({ inspectContent: e.target.checked })} />
        <span>
          Inspect print content for sensitive data
          <span className="block text-xs text-slate-400">
            Supported spool data: XPS, EMF text, PDF, plain text. PCL/PostScript and image-only pages are reported as not inspectable (no OCR).
            {blocking ? ' Without inspection only the rules below can block.' : ' Off by default for monitoring.'}
          </span>
        </span>
      </label>

      <div className={`space-y-2 ${inspecting ? '' : 'opacity-50'}`}>
        <p className="text-sm font-medium text-slate-700">Detectors</p>
        <div className="grid gap-2 sm:grid-cols-2">
          {PRINT_DETECTOR_GROUPS.map((g) => (
            <div key={g.category} className="rounded border border-slate-100 p-2">
              <p className="text-xs font-medium text-slate-700">{g.label}</p>
              {g.detectors.map((d) => (
                <label key={d.value} className="mt-1 flex items-start gap-2 text-xs text-slate-700">
                  <input type="checkbox" className="mt-0.5" disabled={!inspecting} checked={state.detectors.includes(d.value)} onChange={() => toggle('detectors', d.value)} />
                  <span>{d.label}{d.hint && <span className="block text-slate-400">{d.hint}</span>}</span>
                </label>
              ))}
            </div>
          ))}
        </div>
        <div className="flex flex-wrap gap-4">
          <NumberField id="print-min-confidence" label="Minimum confidence (0-1)" value={state.minConfidence} onChange={(v) => set({ minConfidence: v })} min="0" max="1" step="0.05" />
          <NumberField id="print-block-risk" label="Sensitive at risk >=" value={state.blockMinRisk} onChange={(v) => set({ blockMinRisk: v })} min="0" max="100" step="1" />
          <NumberField id="print-alert-risk" label="Suspicious at risk >=" value={state.alertMinRisk} onChange={(v) => set({ alertMinRisk: v })} min="0" max="100" step="1" />
        </div>
        <p className="text-xs text-slate-400">
          Risk 0-100 from the strongest finding, other kinds of sensitive data, a file/PDF/network destination, size and
          repeated sensitive jobs. Weak findings (confidence below 0.6) never score above 49.
        </p>
      </div>

      <div className="space-y-2 border-t border-slate-200 pt-3">
        <p className="text-sm font-medium text-slate-700">Decisions {blocking ? '' : '(applied only by a blocking policy; monitoring logs what would happen)'}</p>
        <div className="flex flex-wrap gap-4">
          <ActionSelect id="print-sensitive-action" label="Sensitive content" value={state.sensitiveAction} onChange={(v) => set({ sensitiveAction: v })} />
          <ActionSelect id="print-suspicious-action" label="Suspicious content" value={state.suspiciousAction} onChange={(v) => set({ suspiciousAction: v })} />
          <ActionSelect id="print-unclassified-action" label="Content not inspectable" hint="unsupported format, spool file unavailable, inspection off" value={state.unclassifiedAction} onChange={(v) => set({ unclassifiedAction: v })} />
          <ActionSelect id="print-default-action" label="Everything else (clean jobs)" value={state.defaultAction} onChange={(v) => set({ defaultAction: v })} />
        </div>
        <p className="text-xs text-slate-400">
          Order: legacy {'"'}Block printing{'"'} &gt; block rules &gt; sensitive content &gt; allow rules &gt; suspicious &gt; not inspectable &gt; everything else.
        </p>
      </div>

      <div className="space-y-3 border-t border-slate-200 pt-3">
        <p className="text-sm font-medium text-slate-700">Rules (block rules always win over allow rules)</p>
        <div className="grid gap-3 sm:grid-cols-2">
          <RuleList id="print-blocked-printers" label="Blocked printers" field="blockedPrinters" hint={'Printer names; * matches anything, e.g. \\\\printsrv\\*'} values={state.blockedPrinters} onChange={(v) => set({ blockedPrinters: v })} />
          <RuleList id="print-allowed-printers" label="Allowed printers" field="allowedPrinters" values={state.allowedPrinters} onChange={(v) => set({ allowedPrinters: v })} />
          <RuleList id="print-blocked-users" label="Blocked users" field="blockedUsers" hint="User names (the domain is ignored -- Windows reports job owners without it)" values={state.blockedUsers} onChange={(v) => set({ blockedUsers: v })} />
          <RuleList id="print-allowed-users" label="Allowed users" field="allowedUsers" values={state.allowedUsers} onChange={(v) => set({ allowedUsers: v })} />
        </div>
        <div className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600" data-testid="print-app-rules-notice">
          <span className="font-medium text-slate-700">No application rules.</span> {APP_RULES_UNSUPPORTED}. Use printer,
          user or destination rules, or content inspection, instead.
          {state.unenforcedAppRules.length > 0 && (
            <span className="mt-1 block text-amber-700">
              This policy has stored application rules that were never enforced ({state.unenforcedAppRules.join(', ')});
              they are removed when you save.
            </span>
          )}
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          {[['blockedDestinations', 'Blocked destinations'], ['allowedDestinations', 'Allowed destinations']].map(([key, label]) => (
            <div key={key}>
              <p className="mb-1 text-xs font-medium text-slate-700">{label}</p>
              {PRINT_DESTINATIONS.map((d) => (
                <label key={d.value} className="flex items-center gap-2 text-xs text-slate-700">
                  <input type="checkbox" checked={state[key].includes(d.value)} onChange={() => toggle(key, d.value)} />
                  {d.label}
                </label>
              ))}
            </div>
          ))}
        </div>
        <label className="flex items-start gap-2 text-xs text-slate-700">
          <input type="checkbox" className="mt-0.5" checked={state.allowRulesOverrideSensitive} onChange={(e) => set({ allowRulesOverrideSensitive: e.target.checked })} />
          <span>
            Allow rules also exempt sensitive content
            <span className="block text-slate-400">Off (recommended): sensitive content is blocked even on an allowed printer, user or destination.</span>
          </span>
        </label>
      </div>

      <details className="border-t border-slate-200 pt-3">
        <summary className="cursor-pointer text-sm font-medium text-slate-700">Advanced</summary>
        <div className="mt-2 space-y-2">
          <label className="flex items-start gap-2 text-xs text-slate-700">
            <input type="checkbox" className="mt-0.5" checked={state.holdJobs} onChange={(e) => set({ holdJobs: e.target.checked })} />
            <span>Pause each job while it is inspected (blocking only; recommended -- otherwise it may print before the decision)</span>
          </label>
          <div className="flex flex-wrap gap-4">
            <NumberField id="print-max-mb" label="Max spool size inspected (MB)" value={state.maxInspectMb} onChange={(v) => set({ maxInspectMb: v })} min="1" max="200" step="1" />
            <NumberField id="print-timeout" label="Inspection timeout (s)" value={state.inspectTimeoutSeconds} onChange={(v) => set({ inspectTimeoutSeconds: v })} min="5" max="120" step="1" />
          </div>
        </div>
      </details>
    </div>
  );
}
