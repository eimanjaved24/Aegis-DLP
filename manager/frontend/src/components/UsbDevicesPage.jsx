import { Fragment, useEffect, useMemo, useState } from 'react';
import { fetchUsbDeviceEvents, fetchUsbDevices } from '../lib/api';
import { cachedFirst } from '../lib/cache';
import { useEndpoints } from '../hooks/useEndpoints';
import { USB_CLASS_OPTIONS } from '../lib/usbConfig';

const PAGE_SIZE = 50;

const CLASS_LABELS = { ...Object.fromEntries(USB_CLASS_OPTIONS.map((c) => [c.value, c.label])), composite: 'Composite (several functions)' };

const ENFORCEMENT_LABELS = {
  not_requested: 'Not blocked',
  disabled_confirmed: 'Disabled (confirmed)',
  already_disabled: 'Already disabled',
  disable_unconfirmed: 'Disable not confirmed (restart may be pending)',
  disable_failed: 'Disable failed -- may still work',
  protected_essential: 'Not disabled: essential device',
  unsupported: 'Not disabled: no safe method',
  legacy_driver_disabled: 'USBSTOR driver off (legacy policy)',
  legacy_not_covered: 'Not covered by legacy policy (not USBSTOR)',
  restored: 'Re-enabled',
  restore_failed: 'Re-enable failed',
};

const EVENT_LABELS = {
  discovered: 'Present at start',
  connected: 'Connected',
  removed: 'Removed',
  metadata_updated: 'Details changed',
  policy_applied: 'Policy applied',
};

const DECISION_LABELS = { allow: 'Allow', alert: 'Alert', block: 'Block' };

const SERIAL_LABELS = {
  device_reported: 'reported by the device',
  not_reported: 'none (the device reports no serial)',
  unavailable: 'unavailable',
};

const STORAGE_LABELS = { usbstor: 'USBSTOR (bulk-only)', uaspstor: 'UASPStor (USB Attached SCSI)', other: 'other storage driver' };

const MOUNT_LABELS = {
  not_storage: 'not a storage device',
  none: 'none',
  pre_enumeration_driver_block: 'driver blocked before the drive mounts (legacy)',
  disabled_after_arrival_volume_may_have_mounted_briefly: 'disabled after it connected -- the drive may have been readable for a moment',
  disabled_while_connected_volume_dismounted: 'disabled while connected -- its drive was removed',
};

const CHARGING_LABELS = {
  not_affected: 'not affected',
  data_disabled_port_power_unchanged_charging_not_guaranteed: 'data disabled; port power unchanged; charging not guaranteed',
  storage_driver_disabled_device_powered_charging_not_guaranteed: 'storage driver off; device powered; charging not guaranteed',
};

const label = (v) => (v ? String(v).replaceAll('_', ' ') : v);

const EMPTY_FILTERS = { endpoint_id: '', class: '', decision: '', enforcement_status: '', present: '', event_type: '' };

export default function UsbDevicesPage() {
  const { endpoints } = useEndpoints();
  const [view, setView] = useState('devices');
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [appliedFilters, setAppliedFilters] = useState(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState(null);

  const endpointById = useMemo(() => new Map(endpoints.map((e) => [e.id, e.display_name || e.hostname])), [endpoints]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    const { present, event_type: eventType, ...common } = appliedFilters;
    const request = view === 'devices'
      ? fetchUsbDevices({ ...common, present, page, pageSize: PAGE_SIZE })
      : fetchUsbDeviceEvents({ ...common, event_type: eventType, page, pageSize: PAGE_SIZE });
    cachedFirst(request, (result) => {
        if (cancelled) return;
        setEntries(result.data);
        setTotal(result.total);
        setLoading(false);
      })
      .catch((err) => {
        if (!cancelled) setError(err.message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [appliedFilters, page, view]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const select = (key, options, all = 'All') => (
    <select value={filters[key]} onChange={(e) => setFilters((f) => ({ ...f, [key]: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
      <option value="">{all}</option>
      {Object.entries(options).map(([value, text]) => <option key={value} value={value}>{text}</option>)}
    </select>
  );
  const rowKey = (e) => e.id || `${e.endpoint_id}:${e.device_key}`;

  return (
    <div className="space-y-3">
      <h2 className="text-lg font-semibold text-slate-900">USB Devices</h2>
      <p className="text-xs text-slate-400">
        USB devices the agents found, from Windows{"'"} device records (vendor/product id, class, interfaces, storage driver) -- device
        descriptors are not read. Serial numbers are shown as their last characters only. {'"'}Disabled{'"'} means Windows reports the device
        or interface disabled; keyboards, mice, hubs, Bluetooth radios and the Windows disk are never disabled.
      </p>

      <div className="flex gap-2" role="tablist">
        {[['devices', 'Devices'], ['events', 'Events']].map(([id, text]) => (
          <button key={id} type="button" role="tab" aria-selected={view === id}
            onClick={() => { setView(id); setPage(1); setExpanded(null); }}
            className={`rounded-md px-3 py-1.5 text-sm font-medium ${view === id ? 'bg-slate-900 text-white' : 'text-slate-600 hover:bg-slate-200'}`}>
            {text}
          </button>
        ))}
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          setPage(1);
          setAppliedFilters({ ...filters });
        }}
        className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3"
      >
        <Field label="Endpoint">
          <select value={filters.endpoint_id} onChange={(e) => setFilters((f) => ({ ...f, endpoint_id: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
            <option value="">All endpoints</option>
            {endpoints.map((e) => <option key={e.id} value={e.id}>{e.display_name || e.hostname}</option>)}
          </select>
        </Field>
        <Field label="Class">{select('class', Object.fromEntries(USB_CLASS_OPTIONS.map((c) => [c.value, c.label])))}</Field>
        <Field label="Decision">{select('decision', DECISION_LABELS)}</Field>
        <Field label="Enforcement">{select('enforcement_status', ENFORCEMENT_LABELS)}</Field>
        {view === 'devices'
          ? <Field label="Connected">{select('present', { true: 'Connected now', false: 'Not connected' })}</Field>
          : <Field label="Event">{select('event_type', EVENT_LABELS)}</Field>}
        <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">Apply</button>
        <button type="button" className="px-2 py-2 text-sm text-slate-500 hover:text-slate-800"
          onClick={() => { setFilters(EMPTY_FILTERS); setPage(1); setAppliedFilters({ ...EMPTY_FILTERS }); }}>
          Clear
        </button>
      </form>

      {error && <p className="text-sm text-red-600">Failed to load USB devices: {error}</p>}

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>{view === 'devices' ? 'Last seen' : 'Time'}</Th>
              <Th>Endpoint</Th>
              <Th>Device</Th>
              <Th>Class</Th>
              <Th>{view === 'devices' ? 'Status' : 'Event'}</Th>
              <Th>Decision</Th>
              <Th>Enforcement</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {!loading && entries.length === 0 && (
              <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-400">No USB devices for these filters.</td></tr>
            )}
            {loading && (
              <tr><td colSpan={7} className="px-4 py-6 text-center text-slate-400">Loading...</td></tr>
            )}
            {!loading && entries.map((e) => {
              const decision = e.last_decision ?? e.decision;
              const enforcement = e.last_enforcement_status ?? e.enforcement_status;
              return (
                <Fragment key={rowKey(e)}>
                  <tr className="cursor-pointer hover:bg-slate-50" onClick={() => setExpanded(expanded === rowKey(e) ? null : rowKey(e))}>
                    <td className="whitespace-nowrap px-4 py-3 text-slate-600">{new Date(e.last_seen_at ?? e.occurred_at).toLocaleString()}</td>
                    <td className="px-4 py-3 font-medium text-slate-900">{e.endpoints?.display_name || e.endpoints?.hostname || endpointById.get(e.endpoint_id) || '—'}</td>
                    <td className="px-4 py-3">
                      <div className="text-slate-900">{e.friendly_name || 'Unnamed device'}</div>
                      <div className="font-mono text-xs text-slate-500">{e.vendor_id ? `${e.vendor_id}:${e.product_id}` : 'no vendor/product id'}</div>
                    </td>
                    <td className="px-4 py-3 text-slate-700">
                      {CLASS_LABELS[e.device_class] || label(e.device_class)}
                      {e.is_composite && <div className="text-xs text-slate-500">{(e.classes || []).map((c) => CLASS_LABELS[c] || c).join(', ')}</div>}
                      {e.essential && <div className="text-xs text-emerald-700">protected</div>}
                    </td>
                    <td className="px-4 py-3 text-slate-700">
                      {view === 'devices' ? (e.present ? 'Connected' : 'Not connected') : EVENT_LABELS[e.event_type]}
                    </td>
                    <td className="px-4 py-3">
                      <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${decision === 'block' ? 'bg-red-100 text-red-800' : decision === 'alert' ? 'bg-amber-100 text-amber-800' : 'bg-slate-100 text-slate-700'}`}>
                        {DECISION_LABELS[decision]}
                      </span>
                      <div className="mt-0.5 text-xs text-slate-500">
                        {label(e.last_decision_reason ?? e.decision_reason)}
                        {e.would_block ? ' (monitoring: would block)' : ''}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-700">{ENFORCEMENT_LABELS[enforcement] || label(enforcement)}</td>
                  </tr>
                  {expanded === rowKey(e) && (
                    <tr className="bg-slate-50">
                      <td colSpan={7} className="px-4 py-3">
                        <div className="grid gap-4 text-xs sm:grid-cols-3">
                          <Detail title="Identification">
                            <Row k="Device key" v={e.device_key} />
                            <Row k="Vendor / product" v={e.vendor_id ? `${e.vendor_id}:${e.product_id}` : 'not reported'} />
                            <Row k="Revision" v={e.revision} />
                            <Row k="Serial" v={e.serial_status === 'device_reported' ? `${e.serial_suffix} (${SERIAL_LABELS.device_reported})` : SERIAL_LABELS[e.serial_status]} />
                            {e.serial_hash && <Row k="Serial hash (for rules)" v={e.serial_hash} />}
                            <Row k="Manufacturer" v={e.manufacturer} />
                            <Row k="Parent hub" v={e.parent_device_key} />
                            <Row k="Details" v={`${label(e.metadata_status)} (Windows device record; descriptors not read)`} />
                            {(e.metadata_errors || []).map((m) => <Row key={m} k="Missing" v={m} />)}
                          </Detail>
                          <Detail title="Functions">
                            {(e.interfaces || []).map((f, i) => (
                              <Row key={i} k={f.number === null || f.number === undefined ? 'Device' : `Interface ${f.number}`}
                                v={`${CLASS_LABELS[f.class] || f.class}${f.class_code ? ` (class ${f.class_code}${f.subclass_code ? `/${f.subclass_code}` : ''}${f.protocol_code ? `/${f.protocol_code}` : ''})` : ''}${f.service ? `, driver ${f.service}` : ''}${f.essential ? ', protected' : ''}`} />
                            ))}
                            <Row k="Storage driver" v={STORAGE_LABELS[e.storage_driver]} />
                            {e.essential && <Row k="Protected because" v={(e.essential_reasons || []).map(label).join(', ')} />}
                          </Detail>
                          <Detail title="Policy and enforcement">
                            <Row k="Rule" v={e.last_matched_rule ?? e.matched_rule} />
                            {e.policy_source && <Row k="Policy" v={label(e.policy_source)} />}
                            <Row k="Enforcement" v={ENFORCEMENT_LABELS[enforcement] || label(enforcement)} />
                            <Row k="Detail" v={e.last_enforcement_detail ?? e.enforcement_detail} />
                            {e.enforcement_scope && e.enforcement_scope !== 'none' && <Row k="Scope" v={label(e.enforcement_scope)} />}
                            {e.mount_prevention && <Row k="Drive access" v={MOUNT_LABELS[e.mount_prevention]} />}
                            {e.charging_status && <Row k="Charging" v={CHARGING_LABELS[e.charging_status]} />}
                            {e.first_seen_at && <Row k="First seen" v={new Date(e.first_seen_at).toLocaleString()} />}
                          </Detail>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>

      {total > PAGE_SIZE && (
        <div className="flex items-center justify-end gap-3 text-sm text-slate-600">
          <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50">Previous</button>
          <span>Page {page} of {totalPages}</span>
          <button type="button" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)} className="rounded-md border border-slate-300 px-3 py-1.5 disabled:opacity-50">Next</button>
        </div>
      )}
    </div>
  );
}

function Detail({ title, children }) {
  return (
    <div>
      <p className="mb-1 font-semibold text-slate-700">{title}</p>
      <div className="space-y-0.5">{children}</div>
    </div>
  );
}

function Row({ k, v }) {
  if (v === null || v === undefined || v === '') return null;
  return (
    <div>
      <span className="text-slate-400">{k}: </span>
      <span className="break-words">{String(v)}</span>
    </div>
  );
}

function Field({ label: text, children }) {
  return (
    <label className="flex flex-col gap-1 text-xs font-medium text-slate-500">
      {text}
      {children}
    </label>
  );
}

function Th({ children }) {
  return <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">{children}</th>;
}
