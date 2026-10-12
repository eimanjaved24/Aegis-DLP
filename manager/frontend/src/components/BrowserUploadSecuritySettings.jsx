import { useState } from 'react';
import {
  BU_ACTION_OPTIONS, BU_BLOCKING_NOTICE, BU_ENFORCEMENT_NOTICE, BU_FILE_CATEGORY_OPTIONS, BU_PII_DETECTORS, browserUploadConflicts,
  browserUploadNotices, normalizeDestination, normalizeExtension,
} from '../lib/browserUploadConfig';

function ChipList({ id, label, values, onChange, normalize, placeholder, invalidMessage }) {
  const [input, setInput] = useState('');
  const [error, setError] = useState(null);

  function add() {
    if (!input.trim()) return;
    const next = [...values];
    for (const raw of input.split(',').map((s) => s.trim()).filter(Boolean)) {
      const v = normalize(raw);
      if (!v) {
        setError(`"${raw}" ${invalidMessage}`);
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
            if (e.key === 'Enter' || e.key === ',') {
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

function CategoryChecks({ title, field, state, set }) {
  const toggle = (value) =>
    set({ [field]: state[field].includes(value) ? state[field].filter((v) => v !== value) : [...state[field], value] });
  return (
    <div>
      <p className="mb-1 text-xs font-medium text-slate-700">{title}</p>
      {BU_FILE_CATEGORY_OPTIONS.map((c) => (
        <label key={c.value} className="flex items-start gap-2 text-xs text-slate-700">
          <input type="checkbox" className="mt-0.5" checked={state[field].includes(c.value)} onChange={() => toggle(c.value)}
            aria-label={`${title}: ${c.label}`} />
          <span>
            {c.label}
            {c.hint && <span className="block text-slate-400">{c.hint}</span>}
          </span>
        </label>
      ))}
    </div>
  );
}

function RuleAction({ id, label, value, onChange, hint, blockLabel }) {
  return (
    <div>
      <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor={id}>{label}</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
        <option value="allow">Allow</option>
        <option value="warn">Warn</option>
        <option value="block">{blockLabel}</option>
      </select>
      {hint && <span className="mt-1 block max-w-xs text-xs text-slate-400">{hint}</span>}
    </div>
  );
}

// Browser upload security, Phase 1 (monitor_browser_uploads).
export default function BrowserUploadSecuritySettings({ state, onChange, version }) {
  const set = (patch) => onChange({ ...state, ...patch });
  const blockLabel = state.enforcement === 'extension' ? 'Block' : 'Block (recorded only)';
  const conflicts = browserUploadConflicts(state);
  const notices = browserUploadNotices(state);
  const toggleDetector = (d) =>
    set({ piiDetectors: state.piiDetectors.includes(d) ? state.piiDetectors.filter((x) => x !== d) : [...state.piiDetectors, d] });

  return (
    <div className="space-y-4 rounded-md border border-slate-200 p-3" data-testid="browser-upload-security-settings">
      <div className="space-y-1 text-xs text-slate-600">
        <p className="text-sm font-medium text-slate-700">Browser upload security</p>
        <p>
          When a file is selected in a browser{"'"}s upload dialog, the agent records the page it was on, hashes the file (SHA-256), scans
          supported formats (text, CSV, JSON, DOCX, XLSX, PDF with a text layer) for personal data -- categories and counts only, never the
          values -- and evaluates this policy. A selection is not proof of an upload: the dialog may have been cancelled.
        </p>
        <p className="font-medium text-amber-700" data-testid="browser-upload-no-blocking">
          {state.enforcement === 'extension' ? BU_ENFORCEMENT_NOTICE : BU_BLOCKING_NOTICE}
        </p>
        {version && (
          <p className="text-slate-400" data-testid="browser-upload-policy-version">
            Policy version {new Date(version).toLocaleString()} -- events record the version they were evaluated under.
          </p>
        )}
      </div>

      <div className="space-y-2 border-t border-slate-200 pt-3" data-testid="browser-upload-enforcement">
        <p className="text-sm font-medium text-slate-700">Enforcement</p>
        <div className="flex flex-wrap gap-4">
          <fieldset>
            <legend className="mb-1 text-xs font-medium text-slate-700">How decisions are applied</legend>
            <label className="flex items-start gap-2 text-xs text-slate-700">
              <input type="radio" name="bu-enforcement" className="mt-0.5" checked={state.enforcement === 'off'} onChange={() => set({ enforcement: 'off' })} />
              <span>Record only (default) <span className="block text-slate-400">decisions are recorded; uploads are never held back</span></span>
            </label>
            <label className="flex items-start gap-2 text-xs text-slate-700">
              <input type="radio" name="bu-enforcement" className="mt-0.5" checked={state.enforcement === 'extension'} onChange={() => set({ enforcement: 'extension' })} />
              <span>Enforce with the browser extension <span className="block text-slate-400">requires the managed Aegis-DLP extension in Chrome / Edge</span></span>
            </label>
          </fieldset>
          {state.enforcement === 'extension' && (
            <>
              <fieldset>
                <legend className="mb-1 text-xs font-medium text-slate-700">When no decision can be obtained</legend>
                <label className="flex items-start gap-2 text-xs text-slate-700">
                  <input type="radio" name="bu-fallback" className="mt-0.5" checked={state.fallbackMode === 'fail_open'} onChange={() => set({ fallbackMode: 'fail_open' })} />
                  <span>Fail open (default) <span className="block text-slate-400">let the upload proceed and record it</span></span>
                </label>
                <label className="flex items-start gap-2 text-xs text-slate-700">
                  <input type="radio" name="bu-fallback" className="mt-0.5" checked={state.fallbackMode === 'fail_closed'} onChange={() => set({ fallbackMode: 'fail_closed' })} />
                  <span>Fail closed <span className="block text-slate-400">stop the upload; the user can retry</span></span>
                </label>
              </fieldset>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bu-timeout">Decision timeout (seconds)</label>
                <input id="bu-timeout" type="number" min="1" max="60" step="1" value={state.decisionTimeoutSec} onChange={(e) => set({ decisionTimeoutSec: e.target.value })}
                  className="w-24 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
                <span className="mt-1 block text-xs text-slate-400">1-60; then the fallback applies.</span>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bu-warn-mode">Warnings</label>
                <select id="bu-warn-mode" value={state.warnMode} onChange={(e) => set({ warnMode: e.target.value })}
                  className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
                  <option value="confirm">Ask the user to confirm (default)</option>
                  <option value="notify">Notify and continue</option>
                </select>
              </div>
            </>
          )}
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bu-max-size">Maximum file size (MB)</label>
            <input id="bu-max-size" type="number" min="1" step="1" value={state.maxFileSizeMb} placeholder="no limit" onChange={(e) => set({ maxFileSizeMb: e.target.value })}
              className="w-28 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
          </div>
        </div>
      </div>

      <div className="flex flex-wrap gap-4 border-t border-slate-200 pt-3">
        <fieldset>
          <legend className="mb-1 text-xs font-medium text-slate-700">Action for a violation</legend>
          {BU_ACTION_OPTIONS.map((o) => (
            <label key={o.value} className="flex items-start gap-2 text-xs text-slate-700">
              <input type="radio" name="bu-action" className="mt-0.5" checked={state.action === o.value} onChange={() => set({ action: o.value })} />
              <span>
                {o.value === 'block' ? blockLabel : o.label}
                <span className="block text-slate-400">
                  {o.value === 'block' && state.enforcement === 'extension' ? 'the extension keeps the file from the page (supported upload paths)' : o.hint}
                </span>
              </span>
            </label>
          ))}
        </fieldset>
        <fieldset>
          <legend className="mb-1 text-xs font-medium text-slate-700">Files analyzed</legend>
          <label className="flex items-start gap-2 text-xs text-slate-700">
            <input type="radio" name="bu-scope" className="mt-0.5" checked={state.scope === 'monitored_extensions'} onChange={() => set({ scope: 'monitored_extensions' })} />
            <span>Selected extensions (default) <span className="block text-slate-400">empty list = common document and archive types</span></span>
          </label>
          <label className="flex items-start gap-2 text-xs text-slate-700">
            <input type="radio" name="bu-scope" className="mt-0.5" checked={state.scope === 'all_files'}
              onChange={() => set({ scope: 'all_files', monitoredExtensions: [] })} />
            <span>Every file</span>
          </label>
        </fieldset>
        {state.scope === 'monitored_extensions' && (
          <div className="min-w-[14rem] flex-1">
            <ChipList id="bu-extensions" label="Extensions" values={state.monitoredExtensions} onChange={(v) => set({ monitoredExtensions: v })}
              normalize={normalizeExtension} placeholder="pdf, docx, csv, then Enter" invalidMessage="is not a valid extension." />
          </div>
        )}
      </div>

      <div className="space-y-2 border-t border-slate-200 pt-3">
        <p className="text-sm font-medium text-slate-700">Sensitive content</p>
        <div className="flex flex-wrap gap-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bu-min-class">Treat as sensitive from</label>
            <select id="bu-min-class" value={state.minClassification} onChange={(e) => set({ minClassification: e.target.value })}
              className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
              <option value="confidential">Confidential (any personal data found)</option>
              <option value="restricted">Restricted only (checksum-verified or bulk)</option>
            </select>
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bu-min-findings">Minimum findings</label>
            <input id="bu-min-findings" type="number" min="1" step="1" value={state.piiMinFindings} onChange={(e) => set({ piiMinFindings: e.target.value })}
              className="w-24 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bu-min-conf">Minimum detection confidence</label>
            <input id="bu-min-conf" type="number" min="0" max="1" step="0.05" value={state.piiMinConfidence} onChange={(e) => set({ piiMinConfidence: e.target.value })}
              className="w-24 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
          </div>
        </div>
        <div className="grid gap-1 sm:grid-cols-3">
          {BU_PII_DETECTORS.map((d) => (
            <label key={d.value} className="flex items-center gap-2 text-xs text-slate-700">
              <input type="checkbox" checked={state.piiDetectors.includes(d.value)} onChange={() => toggleDetector(d.value)} aria-label={`Detect ${d.label}`} />
              {d.label}
            </label>
          ))}
        </div>
      </div>

      <div className="grid gap-4 border-t border-slate-200 pt-3 sm:grid-cols-2">
        <CategoryChecks title="Blocked file types" field="blockedFileCategories" state={state} set={set} />
        <CategoryChecks title="Allowed file types (skip the incomplete-scan rule)" field="allowedFileCategories" state={state} set={set} />
      </div>

      <div className="space-y-2 border-t border-slate-200 pt-3">
        <p className="text-sm font-medium text-slate-700">Destinations</p>
        <div className="grid gap-3 sm:grid-cols-2">
          <ChipList id="bu-blocked-dest" label="Blocked destinations" values={state.blockedDestinations} onChange={(v) => set({ blockedDestinations: v })}
            normalize={normalizeDestination} placeholder="wetransfer.com, then Enter" invalidMessage="is not a host name (no https://, path or port)." />
          <ChipList id="bu-allowed-dest" label="Allowed destinations" values={state.allowedDestinations} onChange={(v) => set({ allowedDestinations: v })}
            normalize={normalizeDestination} placeholder="corp.sharepoint.com, then Enter" invalidMessage="is not a host name (no https://, path or port)." />
        </div>
        <p className="text-xs text-slate-400">
          A rule matches the host and its subdomains. The destination is the page the browser showed when the file was selected (read from
          the address bar), not a confirmed upload target; it is unknown when the address bar could not be read.
        </p>
        <div className="flex flex-wrap gap-4">
          <RuleAction id="bu-unknown-dest" label="Page unknown" value={state.unknownDestinationAction}
            onChange={(v) => set({ unknownDestinationAction: v })} hint="Default: allow." blockLabel={blockLabel} />
          <RuleAction id="bu-incomplete" label="Content not fully scanned" value={state.incompleteScanAction}
            onChange={(v) => set({ incompleteScanAction: v })} hint="Unsupported, encrypted, too large, changed or unreadable files. Default: warn." blockLabel={blockLabel} />
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bu-alert-risk">Alert at risk {'>='}</label>
            <input id="bu-alert-risk" type="number" min="0" max="100" step="1" value={state.alertMinRisk} onChange={(e) => set({ alertMinRisk: e.target.value })}
              className="w-24 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
            <span className="mt-1 block text-xs text-slate-400">0-100 heuristic, not a probability.</span>
          </div>
        </div>
      </div>

      <div className="space-y-1 border-t border-slate-200 pt-3 text-xs" data-testid="browser-upload-policy-summary">
        <p className="text-slate-500">
          Rules apply in this order: blocked destination, blocked file type, allowed destination, sensitive content, allowed file type,
          incomplete scan, unknown page; otherwise allow.
        </p>
        {conflicts.map((c) => <p key={c} className="text-red-600">Conflict: {c}</p>)}
        {notices.filter((n) => n !== BU_BLOCKING_NOTICE && n !== BU_ENFORCEMENT_NOTICE).map((n) => <p key={n} className="text-amber-700">Note: {n}</p>)}
      </div>
    </div>
  );
}
