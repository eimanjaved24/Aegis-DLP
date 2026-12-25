import { useState } from 'react';
import {
  BT_CATEGORY_OPTIONS, bluetoothConflicts, bluetoothImpactWarnings, describeBluetoothRule, normalizeBluetoothRule,
} from '../lib/bluetoothConfig';

function DeviceRules({ id, label, values, onChange }) {
  const [input, setInput] = useState('');
  const [error, setError] = useState(null);

  function add() {
    if (!input.trim()) return;
    const next = [...values];
    for (const raw of input.split(',').map((s) => s.trim()).filter(Boolean)) {
      const v = normalizeBluetoothRule(raw);
      if (!v) {
        setError(`"${raw}" is not a valid rule. Use address=AA:BB:CC:DD:EE:FF, a bt-… device key, or vendor:sig|usb:vvvv[:pppp].`);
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
          <span key={v} title={describeBluetoothRule(v)} className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
            {v.startsWith('address=') ? `address=…${v.slice(-5)}` : v}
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
          placeholder={values.length === 0 ? 'address=AA:BB:…, then Enter' : 'Add another...'}
          className="min-w-[10rem] flex-1 border-none px-1 py-0.5 text-sm outline-none"
        />
      </div>
      {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
    </div>
  );
}

function CategoryChecks({ title, field, state, set, blockList }) {
  const toggle = (value) =>
    set({ [field]: state[field].includes(value) ? state[field].filter((v) => v !== value) : [...state[field], value] });
  return (
    <div>
      <p className="mb-1 text-xs font-medium text-slate-700">{title}</p>
      {BT_CATEGORY_OPTIONS.map((c) => {
        const locked = blockList && c.protected;
        return (
          <label key={c.value} className={`flex items-start gap-2 text-xs ${locked ? 'text-slate-400' : 'text-slate-700'}`}>
            <input type="checkbox" className="mt-0.5" disabled={locked} checked={!locked && state[field].includes(c.value)}
              onChange={() => toggle(c.value)} aria-label={`${blockList ? 'Block' : 'Allow'} ${c.label}`} />
            <span>
              {c.label}
              {locked ? <span className="block">never blocked (protected input)</span> : c.hint && <span className="block text-slate-400">{c.hint}</span>}
            </span>
          </label>
        );
      })}
    </div>
  );
}

// Bluetooth device security (monitor_bluetooth_devices / block_bluetooth_devices).
export default function BluetoothSecuritySettings({ type, state, onChange }) {
  const blocking = type === 'block_bluetooth_devices';
  const set = (patch) => onChange({ ...state, ...patch });
  const conflicts = bluetoothConflicts(state);
  const impact = bluetoothImpactWarnings(state, type);

  return (
    <div className="space-y-4 rounded-md border border-slate-200 p-3" data-testid="bluetooth-security-settings">
      <div className="space-y-1 text-xs text-slate-600">
        <p className="text-sm font-medium text-slate-700">Bluetooth device security</p>
        <p>
          <span className="font-medium">Monitoring</span> keeps an inventory of paired Bluetooth devices (Classic and Low Energy) -- name,
          type, category, connection -- and records pairing, removal, connections and policy decisions with a risk score.{' '}
          {blocking
            ? <><span className="font-medium">Blocking</span> acts on a device <span className="font-medium">after it has paired</span>.</>
            : 'Monitoring never acts on a device; it reports what a blocking policy would do.'}
        </p>
        <p className="text-amber-700" data-testid="bluetooth-pairing-limit">
          Pairing requests can{"'"}t be intercepted: Windows does not let the agent observe or refuse a pairing before it completes. A blocked
          device is detected once paired and then remediated. Keyboards, mice and other input devices are never remediated.
        </p>
      </div>

      <div className="space-y-3 border-t border-slate-200 pt-3">
        <p className="text-sm font-medium text-slate-700">Device rules (block rules always win over allow rules)</p>
        <div className="grid gap-3 sm:grid-cols-2">
          <DeviceRules id="bt-blocked-devices" label="Blocked devices" values={state.blockedDevices} onChange={(v) => set({ blockedDevices: v })} />
          <DeviceRules id="bt-allowed-devices" label="Allowed (approved) devices" values={state.allowedDevices} onChange={(v) => set({ allowedDevices: v })} />
        </div>
        <p className="text-xs text-slate-400">
          By address (stored only as a device key), by device key from Bluetooth Devices, or by Device ID vendor[:product] -- many devices
          report no Device ID, and some phones and BLE devices use changing (private) addresses, so a device rule may stop matching after
          the device re-pairs. An allowed device is exempt from category blocks.
        </p>
      </div>

      <div className="grid gap-4 border-t border-slate-200 pt-3 sm:grid-cols-2">
        <CategoryChecks title="Blocked categories" field="blockedCategories" state={state} set={set} blockList />
        <CategoryChecks title="Allowed categories" field="allowedCategories" state={state} set={set} />
      </div>

      <div className="flex flex-wrap gap-4 border-t border-slate-200 pt-3">
        <div>
          <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bt-unknown-action">Unclassified or address-less devices</label>
          <select id="bt-unknown-action" value={state.unknownDeviceAction} onChange={(e) => set({ unknownDeviceAction: e.target.value })}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
            <option value="alert">Allow and alert (default)</option>
            <option value="allow">Allow (log only)</option>
            <option value="block">Block</option>
          </select>
        </div>
        <label className="flex items-start gap-2 self-end text-xs text-slate-700">
          <input type="checkbox" className="mt-0.5" checked={state.requireApproval} onChange={(e) => set({ requireApproval: e.target.checked })} />
          <span>
            Require approval
            <span className="block text-slate-400">Devices must match an allowed device or category.</span>
          </span>
        </label>
        <div>
          <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bt-spoofed-action">Spoofed input devices</label>
          <select id="bt-spoofed-action" value={state.spoofedDeviceAction} onChange={(e) => set({ spoofedDeviceAction: e.target.value })}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
            <option value="block">Block (default)</option>
            <option value="alert">Allow and alert</option>
          </select>
          <span className="mt-1 block max-w-xs text-xs text-slate-400">
            Claims to be a keyboard, mouse or other input device but also offers file transfer, serial or networking.
          </span>
        </div>
        {state.requireApproval && (
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bt-unapproved-action">Unapproved devices</label>
            <select id="bt-unapproved-action" value={state.unapprovedDeviceAction} onChange={(e) => set({ unapprovedDeviceAction: e.target.value })}
              className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
              <option value="alert">Allow and alert (default)</option>
              <option value="block">Block</option>
            </select>
          </div>
        )}
      </div>

      <div className="flex flex-wrap gap-4 border-t border-slate-200 pt-3">
        {blocking && (
          <fieldset>
            <legend className="mb-1 text-xs font-medium text-slate-700">Post-pairing remediation</legend>
            <label className="flex items-start gap-2 text-xs text-slate-700">
              <input type="radio" name="bt-remediation" className="mt-0.5" checked={state.remediation === 'disable_device'} onChange={() => set({ remediation: 'disable_device' })} />
              <span>Disable the device (default) <span className="block text-slate-400">reversible: re-enabled if the policy later allows it</span></span>
            </label>
            <label className="flex items-start gap-2 text-xs text-slate-700">
              <input type="radio" name="bt-remediation" className="mt-0.5" checked={state.remediation === 'remove_pairing'} onChange={() => set({ remediation: 'remove_pairing' })} />
              <span>Remove the pairing <span className="block text-slate-400">the user has to pair again once it is allowed</span></span>
            </label>
          </fieldset>
        )}
        <div>
          <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="bt-alert-risk">Alert at risk {'>='}</label>
          <input id="bt-alert-risk" type="number" min="0" max="100" step="1" value={state.alertMinRisk} onChange={(e) => set({ alertMinRisk: e.target.value })}
            className="w-24 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
          <span className="mt-1 block text-xs text-slate-400">0-100 policy heuristic, not a probability of compromise.</span>
        </div>
        <label className="flex items-start gap-2 self-end text-xs text-slate-700">
          <input type="checkbox" className="mt-0.5" checked={state.applyToPaired} onChange={(e) => set({ applyToPaired: e.target.checked })} />
          <span>
            Apply changes to devices already paired
            <span className="block text-slate-400">Off: a new block applies the next time a device pairs.</span>
          </span>
        </label>
      </div>

      {(conflicts.length > 0 || impact.length > 0) && (
        <div className="space-y-1 border-t border-slate-200 pt-3 text-xs" data-testid="bluetooth-policy-summary">
          {conflicts.map((c) => <p key={c} className="text-red-600">Conflict: {c}</p>)}
          {impact.map((w) => <p key={w} className="text-amber-700">Impact: {w}</p>)}
        </div>
      )}
    </div>
  );
}
