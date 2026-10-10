import { useState } from 'react';
import { UNKNOWN_DEVICE_ACTIONS, USB_CLASS_OPTIONS, describeUsbRule, normalizeUsbRule } from '../lib/usbConfig';

// Device rules as chips, checked as they are typed.
function DeviceRules({ id, label, values, onChange }) {
  const [input, setInput] = useState('');
  const [error, setError] = useState(null);

  function add() {
    if (!input.trim()) return;
    const next = [...values];
    for (const raw of input.split(',').map((s) => s.trim()).filter(Boolean)) {
      const v = normalizeUsbRule(raw);
      if (!v) {
        setError(`"${raw}" is not a valid rule. Use 0781, 0781:5581, 0781:5581:serial=<serial> or a dev-… device key.`);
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
          <span key={v} title={describeUsbRule(v)} className="inline-flex items-center gap-1 rounded-full bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
            {v.includes(':serial=') ? v.replace(/:serial=.*/, ':serial=…') : v}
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
          placeholder={values.length === 0 ? 'e.g. 0781:5581, then Enter' : 'Add another...'}
          className="min-w-[10rem] flex-1 border-none px-1 py-0.5 text-sm outline-none"
        />
      </div>
      {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
    </div>
  );
}

// USB device security (monitor_usb_devices / block_usb_devices).
export default function UsbSecuritySettings({ type, state, onChange }) {
  const blocking = type === 'block_usb_devices';
  const set = (patch) => onChange({ ...state, ...patch });
  const toggle = (key, value) =>
    set({ [key]: state[key].includes(value) ? state[key].filter((v) => v !== value) : [...state[key], value] });

  return (
    <div className="space-y-4 rounded-md border border-slate-200 p-3" data-testid="usb-security-settings">
      <div className="space-y-1 text-xs text-slate-600">
        <p className="text-sm font-medium text-slate-700">USB device security</p>
        <p>
          <span className="font-medium">Monitoring</span> records every USB device (vendor/product id, class, interfaces, storage driver) and when
          it connects or disconnects. <span className="font-medium">Blocking</span> {blocking ? 'disables' : 'would disable (monitoring only logs it)'}{' '}
          matching devices with Windows{"'"} device disable -- only the matching interface of a multi-function device.
        </p>
        <p className="text-amber-700">
          Keyboards, mice and other input devices, hubs, Bluetooth radios and the Windows disk are never disabled. A drive can be readable for a
          moment after it is plugged in, before it is disabled. Disabling stops data access; charging is not guaranteed to continue. The agent
          needs to run as its service (LocalSystem) to disable devices.
        </p>
      </div>

      <div className="space-y-3 border-t border-slate-200 pt-3">
        <p className="text-sm font-medium text-slate-700">Device rules (block rules always win over allow rules)</p>
        <div className="grid gap-3 sm:grid-cols-2">
          <DeviceRules id="usb-blocked-devices" label="Blocked devices" values={state.blockedDevices} onChange={(v) => set({ blockedDevices: v })} />
          <DeviceRules id="usb-allowed-devices" label="Allowed (approved) devices" values={state.allowedDevices} onChange={(v) => set({ allowedDevices: v })} />
        </div>
        <p className="text-xs text-slate-400">
          Vendor (0781), vendor:product (0781:5581), one unit by serial (0781:5581:serial=…; only devices that report a serial -- many do not,
          and some share one), or one device by its key from USB Devices. An allowed device is exempt from class blocks.
        </p>
      </div>

      <div className="space-y-2 border-t border-slate-200 pt-3">
        <p className="text-sm font-medium text-slate-700">Classes</p>
        <div className="grid gap-x-4 gap-y-1 sm:grid-cols-2">
          {USB_CLASS_OPTIONS.map((c) => (
            <label key={c.value} className={`flex items-start gap-2 text-xs ${c.protected ? 'text-slate-400' : 'text-slate-700'}`}>
              <input
                type="checkbox"
                className="mt-0.5"
                disabled={c.protected}
                checked={!c.protected && state.blockedClasses.includes(c.value)}
                onChange={() => toggle('blockedClasses', c.value)}
                aria-label={`Block ${c.label}`}
              />
              <span>
                Block {c.label}
                {c.protected ? <span className="block">never blocked (protected)</span> : c.hint && <span className="block text-slate-400">{c.hint}</span>}
              </span>
            </label>
          ))}
        </div>
      </div>

      <div className="flex flex-wrap gap-4 border-t border-slate-200 pt-3">
        <div>
          <label className="mb-1 block text-xs font-medium text-slate-700" htmlFor="usb-unknown-action">Devices with no vendor/product id or class</label>
          <select id="usb-unknown-action" value={state.unknownDeviceAction} onChange={(e) => set({ unknownDeviceAction: e.target.value })}
            className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
            {UNKNOWN_DEVICE_ACTIONS.map((a) => <option key={a.value} value={a.value}>{a.label}</option>)}
          </select>
        </div>
        <label className="flex items-start gap-2 self-end text-xs text-slate-700">
          <input type="checkbox" className="mt-0.5" checked={state.applyToConnected} onChange={(e) => set({ applyToConnected: e.target.checked })} />
          <span>
            Apply changes to devices already connected
            <span className="block text-slate-400">Off: a new block applies the next time the device is connected.</span>
          </span>
        </label>
      </div>
    </div>
  );
}
