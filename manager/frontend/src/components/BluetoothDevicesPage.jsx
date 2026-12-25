import { Fragment, useEffect, useMemo, useState } from 'react';
import { fetchBluetoothDeviceEvents, fetchBluetoothDevices } from '../lib/api';
import { cachedFirst } from '../lib/cache';
import { useEndpoints } from '../hooks/useEndpoints';
import { BT_CATEGORY_OPTIONS } from '../lib/bluetoothConfig';

const PAGE_SIZE = 50;

const CATEGORY_LABELS = Object.fromEntries(BT_CATEGORY_OPTIONS.map((c) => [c.value, c.label]));
const TRANSPORT_LABELS = { classic: 'Classic', le: 'Low Energy', unknown: 'Unknown' };
const EVENT_LABELS = {
  discovered: 'In existing inventory',
  paired: 'Paired',
  removed: 'Removed / unpaired',
  connected: 'Connected',
  disconnected: 'Disconnected',
  metadata_updated: 'Details changed',
  policy_applied: 'Policy applied',
};
const DECISION_LABELS = { allow: 'Allow', alert: 'Alert', block: 'Block' };
const ENFORCEMENT_LABELS = {
  not_requested: 'No action',
  remediated_confirmed: 'Remediated after pairing (verified)',
  already_remediated: 'Remains remediated',
  remediation_unverified: 'Remediation not verified',
  remediation_failed: 'Remediation failed -- may still work',
  remediation_unsupported: 'Not remediated: no safe method',
  protected_input: 'Not remediated: input device',
  backoff: 'Remediation paused after repeated failures',
  restored: 'Re-enabled',
  restore_failed: 'Re-enable failed',
};
const REMEDIATION_LABELS = { none: '', disable_device: 'device disabled', remove_pairing: 'pairing removed' };
const TRI = { yes: 'Yes', no: 'No', unknown: 'Unknown' };
const BANDS = { low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };
const BAND_STYLE = { low: 'bg-slate-100 text-slate-700', medium: 'bg-amber-100 text-amber-800', high: 'bg-orange-100 text-orange-800', critical: 'bg-red-100 text-red-800' };

const label = (v) => (v ? String(v).replaceAll('_', ' ') : v);
const EMPTY_FILTERS = { endpoint_id: '', category: '', transport: '', decision: '', enforcement_status: '', risk_band: '', paired: '', event_type: '', from: '', to: '' };

export default function BluetoothDevicesPage() {
  const { endpoints } = useEndpoints();
  const [view, setView] = useState('devices');
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [applied, setApplied] = useState(EMPTY_FILTERS);
  const [page, setPage] = useState(1);
  const [entries, setEntries] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState(null);
  const [reload, setReload] = useState(0);

  const endpointById = useMemo(() => new Map(endpoints.map((e) => [e.id, e.display_name || e.hostname])), [endpoints]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    const { paired, event_type: eventType, from, to, ...common } = applied;
    const request = view === 'devices'
      ? fetchBluetoothDevices({ ...common, paired, page, pageSize: PAGE_SIZE })
      : fetchBluetoothDeviceEvents({ ...common, event_type: eventType, from, to, page, pageSize: PAGE_SIZE });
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
  }, [applied, page, view, reload]);

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const select = (key, options, all = 'All') => (
    <select value={filters[key]} onChange={(e) => setFilters((f) => ({ ...f, [key]: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
      <option value="">{all}</option>
      {Object.entries(options).map(([value, text]) => <option key={value} value={value}>{text}</option>)}
    </select>
  );
  const rowKey = (e, i) => e.id || `${e.endpoint_id}:${e.device_key}:${i}`;

  return (
    <div className="space-y-3">
      <h2 className="text-lg font-semibold text-slate-900">Bluetooth Devices</h2>
      <p className="text-xs text-slate-400">
        Paired Bluetooth devices the agents found (Classic and Low Energy) and what happened to them. Addresses are never stored: a device
        is identified by a key and the last two bytes of its address. {'"'}Remediated{'"'} always means after pairing -- pairing requests
        can{"'"}t be intercepted on Windows. Risk is a 0-100 policy heuristic, not a probability of compromise.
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
          setApplied({ ...filters });
        }}
        className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3"
      >
        <Field label="Endpoint">
          <select value={filters.endpoint_id} onChange={(e) => setFilters((f) => ({ ...f, endpoint_id: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
            <option value="">All endpoints</option>
            {endpoints.map((e) => <option key={e.id} value={e.id}>{e.display_name || e.hostname}</option>)}
          </select>
        </Field>
        <Field label="Category">{select('category', CATEGORY_LABELS)}</Field>
        <Field label="Transport">{select('transport', TRANSPORT_LABELS)}</Field>
        <Field label="Decision">{select('decision', DECISION_LABELS)}</Field>
        <Field label="Enforcement">{select('enforcement_status', ENFORCEMENT_LABELS)}</Field>
        <Field label="Severity">{select('risk_band', BANDS)}</Field>
        {view === 'devices'
          ? <Field label="Paired">{select('paired', TRI)}</Field>
          : (
            <>
              <Field label="Event">{select('event_type', EVENT_LABELS)}</Field>
              <Field label="From"><input type="date" value={filters.from} onChange={(e) => setFilters((f) => ({ ...f, from: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" /></Field>
              <Field label="To"><input type="date" value={filters.to} onChange={(e) => setFilters((f) => ({ ...f, to: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" /></Field>
            </>
          )}
        <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">Apply</button>
        <button type="button" className="px-2 py-2 text-sm text-slate-500 hover:text-slate-800"
          onClick={() => { setFilters(EMPTY_FILTERS); setPage(1); setApplied({ ...EMPTY_FILTERS }); }}>
          Clear
        </button>
      </form>

      {error && (
        <p className="text-sm text-red-600">
          Failed to load Bluetooth devices: {error}{' '}
          <button type="button" className="font-medium underline" onClick={() => setReload((n) => n + 1)}>Retry</button>
        </p>
      )}

      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50">
            <tr>
              <Th>{view === 'devices' ? 'Last seen' : 'Time'}</Th>
              <Th>Endpoint</Th>
              <Th>Device</Th>
              <Th>Category</Th>
              <Th>{view === 'devices' ? 'Paired / connected' : 'Event'}</Th>
              <Th>Decision</Th>
              <Th>Risk</Th>
              <Th>Enforcement</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {!loading && !error && entries.length === 0 && (
              <tr><td colSpan={8} className="px-4 py-6 text-center text-slate-400">No Bluetooth devices for these filters.</td></tr>
            )}
            {loading && <tr><td colSpan={8} className="px-4 py-6 text-center text-slate-400">Loading...</td></tr>}
            {!loading && entries.map((e, i) => {
              const decision = e.last_decision ?? e.decision;
              const enforcement = e.last_enforcement_status ?? e.enforcement_status;
              const key = rowKey(e, i);
              return (
                <Fragment key={key}>
                  <tr className="cursor-pointer hover:bg-slate-50" onClick={() => setExpanded(expanded === key ? null : key)}>
                    <td className="whitespace-nowrap px-4 py-3 text-slate-600">{new Date(e.last_seen_at ?? e.occurred_at).toLocaleString()}</td>
                    <td className="px-4 py-3 font-medium text-slate-900">{e.endpoints?.display_name || e.endpoints?.hostname || endpointById.get(e.endpoint_id) || '—'}</td>
                    <td className="px-4 py-3">
                      <div className="text-slate-900">{e.name || 'Unnamed device'}</div>
                      <div className="text-xs text-slate-500">{TRANSPORT_LABELS[e.transport]}{e.address_suffix ? ` · ${e.address_suffix}` : ''}</div>
                    </td>
                    <td className="px-4 py-3 text-slate-700">
                      {(e.categories || []).map((c) => CATEGORY_LABELS[c] || c).join(', ')}
                      {e.protected && <div className="text-xs text-emerald-700">protected input</div>}
                    </td>
                    <td className="px-4 py-3 text-slate-700">
                      {view === 'devices' ? `${TRI[e.paired]} / ${TRI[e.connected]}` : EVENT_LABELS[e.event_type]}
                      {e.reconciled && <div className="text-xs text-slate-500">found at agent start</div>}
                    </td>
                    <td className="px-4 py-3">
                      <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${decision === 'block' ? 'bg-red-100 text-red-800' : decision === 'alert' ? 'bg-amber-100 text-amber-800' : 'bg-slate-100 text-slate-700'}`}>
                        {DECISION_LABELS[decision]}
                      </span>
                      <div className="mt-0.5 text-xs text-slate-500">{label(e.last_decision_reason ?? e.decision_reason)}{e.would_block ? ' (monitoring: would block)' : ''}</div>
                    </td>
                    <td className="px-4 py-3">
                      <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${BAND_STYLE[e.risk_band]}`}>{e.risk_score} {BANDS[e.risk_band]}</span>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-700">
                      {ENFORCEMENT_LABELS[enforcement]}
                      {REMEDIATION_LABELS[e.remediation_action] && <div className="text-slate-500">{REMEDIATION_LABELS[e.remediation_action]}</div>}
                    </td>
                  </tr>
                  {expanded === key && (
                    <tr className="bg-slate-50">
                      <td colSpan={8} className="px-4 py-3">
                        <div className="grid gap-4 text-xs sm:grid-cols-3">
                          <Detail title="Identification">
                            <Row k="Device key" v={e.device_key} />
                            <Row k="Address" v={e.address_suffix ? `${e.address_suffix} (last two bytes; the address is not stored)` : 'not exposed by Windows'} />
                            <Row k="Transport" v={TRANSPORT_LABELS[e.transport]} />
                            <Row k="Manufacturer" v={e.manufacturer} />
                            {e.vendor_id && <Row k="Device ID" v={`${e.vendor_id_source === 'usb_if' ? 'USB-IF' : 'Bluetooth SIG'} vendor ${e.vendor_id}${e.product_id ? `, product ${e.product_id}` : ''}`} />}
                            {e.class_of_device && <Row k="Class of Device" v={e.class_of_device} />}
                            {e.metadata_status && <Row k="Details" v={label(e.metadata_status)} />}
                            {(e.metadata_errors || []).map((m) => <Row key={m} k="Missing" v={m} />)}
                            <Row k="First seen" v={e.first_seen_at && new Date(e.first_seen_at).toLocaleString()} />
                          </Detail>
                          <Detail title="Capabilities">
                            {(e.capabilities || []).map((c, j) => <Row key={j} k={CATEGORY_LABELS[c.category] || c.category} v={`from ${c.evidence.replace('service:', 'service 0x').replace('gatt:', 'GATT 0x').replaceAll('_', ' ')}`} />)}
                            {(e.capabilities || []).length === 0 && <Row k="Evidence" v="none exposed (unclassified)" />}
                            {e.previous_state && <Row k="Before" v={`paired ${e.previous_state.paired}, connected ${e.previous_state.connected}`} />}
                          </Detail>
                          <Detail title="Policy, risk and enforcement">
                            <Row k="Rule" v={e.last_matched_rule ?? e.matched_rule} />
                            {e.policy_source && <Row k="Policy" v={label(e.policy_source)} />}
                            <Row k="Enforcement" v={ENFORCEMENT_LABELS[enforcement]} />
                            <Row k="Detail" v={e.last_enforcement_detail ?? e.enforcement_detail} />
                            {(e.risk_factors || []).map((f) => <Row key={f.code} k={`${f.points > 0 ? '+' : ''}${f.points}`} v={f.description} />)}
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
