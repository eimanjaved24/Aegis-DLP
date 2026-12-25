import { Fragment, useEffect, useMemo, useState } from 'react';
import {
  cancelCommand, fetchEnforcementCommands, fetchEnforcementResult, fetchEnforcementResults, fetchEnforcementSummary,
  issueEnforcementCommand,
} from '../lib/api';
import { cachedFirst } from '../lib/cache';
import { useEndpoints } from '../hooks/useEndpoints';
import { useAuth } from '../hooks/useAuth';

// Enforcement Center: what the Central Enforcement Engine actually did on
// endpoints (structured results), and authorised remote enforcement commands.
// Honest by construction: "succeeded" is shown as verified or unverified,
// "acknowledged" is never shown as success, and only actions agents support
// are offered (no endpoint isolation: not supported, see
// docs/ENDPOINT_ISOLATION_DESIGN.md).

const PAGE_SIZE = 50;
const STATUSES = ['succeeded', 'partially_succeeded', 'failed', 'unsupported', 'rejected', 'expired', 'cancelled', 'pending', 'accepted', 'executing'];
const ACTIONS = ['block', 'allow', 'warn_user', 'notify_user', 'quarantine_file', 'restore_quarantined_file', 'kill_process', 'disable_device', 'enable_device', 'remove_pairing'];
const ORIGINS = ['local_policy', 'remote_command', 'module_reported', 'agent_lifecycle'];
const STATUS_STYLE = {
  succeeded: 'bg-emerald-100 text-emerald-800',
  partially_succeeded: 'bg-amber-100 text-amber-800',
  failed: 'bg-red-100 text-red-800',
  unsupported: 'bg-slate-200 text-slate-700',
  rejected: 'bg-red-50 text-red-700',
  expired: 'bg-slate-100 text-slate-600',
  cancelled: 'bg-slate-100 text-slate-600',
};
const OPEN_COMMAND = new Set(['pending', 'acknowledged', 'accepted', 'executing']);
const label = (v) => (v ? String(v).replaceAll('_', ' ') : '');
const when = (v) => (v ? new Date(v).toLocaleString() : '');

// Remote actions the agent implements. confirm(p) is the target the admin
// must type again (the server checks the same string).
const REMOTE_ACTIONS = {
  notify_user: {
    text: 'Notify user', fields: [['title', 'Title'], ['message', 'Message', 'textarea'], ['session_id', 'Session id (blank = all signed-in users)']],
  },
  quarantine_file: { text: 'Quarantine file', fields: [['path', 'Full local file path']], confirm: (p) => p.path },
  restore_quarantined_file: { text: 'Restore quarantined file', fields: [['quarantine_id', 'Quarantine id']] },
  kill_process: {
    text: 'Terminate process', fields: [['pid', 'Process id'], ['image_path', 'Full executable path'], ['start_time', 'Process start time (optional, ISO)']],
    confirm: (p) => `${p.pid}:${p.image_path}`,
  },
  disable_device: { text: 'Disable USB device', fields: [['instance_id', 'Device instance id']], fixed: { device_family: 'usb' }, confirm: (p) => p.instance_id },
  enable_device: { text: 'Re-enable USB device (remote-disabled only)', fields: [['instance_id', 'Device instance id']], fixed: { device_family: 'usb' } },
};

function Badge({ status, verified }) {
  return (
    <span className={`rounded px-1.5 py-0.5 text-xs font-medium ${STATUS_STYLE[status] || 'bg-slate-100 text-slate-700'}`}>
      {label(status)}
      {status === 'succeeded' || status === 'partially_succeeded' ? (verified ? ' · verified' : ' · unverified') : ''}
    </span>
  );
}

function Overview({ days, setDays, reload }) {
  const [s, setS] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    let alive = true;
    cachedFirst(fetchEnforcementSummary(days), (r) => alive && setS(r)).catch((e) => alive && setError(e.message));
    return () => { alive = false; };
  }, [days, reload]);
  const tile = (name, value, tone = 'text-slate-900') => (
    <div className="rounded-md border border-slate-200 bg-white px-3 py-2">
      <div className="text-xs text-slate-500">{name}</div>
      <div className={`text-xl font-semibold ${tone}`}>{value ?? '–'}</div>
    </div>
  );
  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2 text-sm">
        <span className="text-slate-600">Last</span>
        <select value={days} onChange={(e) => setDays(Number(e.target.value))} className="rounded-md border border-slate-300 px-2 py-1">
          {[1, 7, 30, 90].map((d) => <option key={d} value={d}>{d} day{d > 1 ? 's' : ''}</option>)}
        </select>
      </div>
      {error && <p className="text-sm text-red-700">{error}</p>}
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
        {tile('Total actions', s?.total)}
        {tile('Succeeded', s?.by_status?.succeeded, 'text-emerald-700')}
        {tile('Verified', s?.verified, 'text-emerald-700')}
        {tile('Partial', s?.by_status?.partially_succeeded, 'text-amber-700')}
        {tile('Failed', s?.by_status?.failed, 'text-red-700')}
        {tile('Unsupported / rejected', s ? (s.by_status.unsupported || 0) + (s.by_status.rejected || 0) : null, 'text-slate-600')}
        {tile('Open remote commands', s?.open_commands)}
      </div>
    </div>
  );
}

function Detail({ id }) {
  const [d, setD] = useState(null);
  const [error, setError] = useState(null);
  useEffect(() => {
    let alive = true;
    fetchEnforcementResult(id).then((r) => alive && setD(r)).catch((e) => alive && setError(e.message));
    return () => { alive = false; };
  }, [id]);
  if (error) return <p className="text-sm text-red-700">{error}</p>;
  if (!d) return <p className="text-sm text-slate-500">Loading…</p>;
  const r = d.result;
  const rows = [
    ['Result code', r.result_code], ['Explanation', r.explanation], ['Failure reason', r.failure_reason],
    ['Attempted', r.attempted ? 'yes' : 'no'], ['Verified', r.verified ? 'yes' : 'no'],
    ['Target', `${label(r.target_type)}: ${r.target_id}`], ['Origin', label(r.origin)], ['Module', r.source_module],
    ['Adapter', r.adapter_name ? `${r.adapter_name} v${r.adapter_version || '?'}` : null],
    ['Policy', r.policy_id ? `${r.policy_id} v${r.policy_version ?? '?'}` : null], ['Decision', r.decision_id],
    ['Policy content hash', r.policy_content_hash], ['Reason code', r.reason_code], ['User SID', r.user_sid],
    ['Requested', when(r.requested_at)], ['Completed', when(r.completed_at)], ['Duration', r.duration_ms != null ? `${r.duration_ms} ms` : null],
  ].filter(([, v]) => v !== null && v !== undefined && v !== '');
  return (
    <div className="grid gap-3 text-sm md:grid-cols-2">
      <dl className="grid grid-cols-[10rem_1fr] gap-x-2 gap-y-1">
        {rows.map(([k, v]) => <Fragment key={k}><dt className="text-slate-500">{k}</dt><dd className="break-all text-slate-900">{v}</dd></Fragment>)}
        {r.metadata && Object.keys(r.metadata).length > 0 && (
          <><dt className="text-slate-500">Metadata</dt><dd className="break-all font-mono text-xs">{JSON.stringify(r.metadata)}</dd></>
        )}
      </dl>
      {d.command && (
        <div>
          <div className="font-medium text-slate-900">Remote command {label(d.command.command_type)}</div>
          <div className="text-xs text-slate-500">requested {when(d.command.requested_at)} by {d.command.requested_by} ({d.command.requested_role || 'unknown role'}){d.command.reason ? ` — ${d.command.reason}` : ''}</div>
          <ol className="mt-2 space-y-1">
            {d.history.map((h) => (
              <li key={h.id} className="text-xs"><span className="font-mono text-slate-500">{when(h.created_at)}</span> {label(h.event)}{h.result_code ? ` — ${h.result_code}` : ''}</li>
            ))}
          </ol>
        </div>
      )}
    </div>
  );
}

function RemoteActionForm({ endpoints, onIssued }) {
  const [endpointId, setEndpointId] = useState('');
  const [type, setType] = useState('notify_user');
  const [params, setParams] = useState({});
  const [reason, setReason] = useState('');
  const [confirmText, setConfirmText] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const spec = REMOTE_ACTIONS[type];
  const parameters = useMemo(() => {
    const p = { ...(spec.fixed || {}) };
    for (const [k] of spec.fields) if (params[k]) p[k] = params[k].trim();
    return p;
  }, [params, spec]);
  const target = spec.confirm ? spec.confirm(parameters) : null;
  const confirmed = !spec.confirm || (confirmText.trim() !== '' && confirmText.trim() === target);

  const submit = async (e) => {
    e.preventDefault();
    if (!endpointId || !confirmed) return;
    setBusy(true);
    setMsg(null);
    try {
      const c = await issueEnforcementCommand(endpointId, {
        command_type: type, parameters, reason: reason.trim() || undefined, ...(spec.confirm ? { confirm_target: confirmText.trim() } : {}),
      });
      setMsg({ ok: true, text: `Command queued (pending until the agent reports back; expires ${when(c.expires_at)}).` });
      setParams({});
      setConfirmText('');
      onIssued();
    } catch (err) {
      setMsg({ ok: false, text: err.message });
    } finally {
      setBusy(false);
    }
  };

  const input = 'w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm';
  return (
    <form onSubmit={submit} className="space-y-2 rounded-md border border-slate-200 bg-white p-3">
      <div className="font-medium text-slate-900">Remote enforcement (one endpoint)</div>
      <p className="text-xs text-slate-500">
        Requires admin with MFA. The agent verifies integrity, expiry and target before acting and reports a structured result.
        Endpoint isolation is not supported. Bluetooth devices cannot be controlled remotely.
      </p>
      <div className="grid gap-2 md:grid-cols-2">
        <select value={endpointId} onChange={(e) => setEndpointId(e.target.value)} className={input} required>
          <option value="">Choose endpoint…</option>
          {endpoints.map((ep) => <option key={ep.id} value={ep.id}>{ep.display_name || ep.hostname}</option>)}
        </select>
        <select value={type} onChange={(e) => { setType(e.target.value); setParams({}); setConfirmText(''); }} className={input}>
          {Object.entries(REMOTE_ACTIONS).map(([k, v]) => <option key={k} value={k}>{v.text}</option>)}
        </select>
        {spec.fields.map(([k, text, kind]) => (kind === 'textarea'
          ? <textarea key={k} placeholder={text} value={params[k] || ''} onChange={(e) => setParams((p) => ({ ...p, [k]: e.target.value }))} className={`${input} md:col-span-2`} rows={3} />
          : <input key={k} placeholder={text} value={params[k] || ''} onChange={(e) => setParams((p) => ({ ...p, [k]: e.target.value }))} className={input} />))}
        <input placeholder="Reason (recorded with the command)" value={reason} onChange={(e) => setReason(e.target.value)} className={`${input} md:col-span-2`} />
      </div>
      {spec.confirm && (
        <div className="rounded-md bg-amber-50 p-2 text-xs text-amber-900">
          This action changes the endpoint. Type the target exactly to confirm:
          <div className="my-1 break-all font-mono">{target || '…'}</div>
          <input value={confirmText} onChange={(e) => setConfirmText(e.target.value)} className={input} placeholder="Type the target again" />
        </div>
      )}
      <div className="flex items-center gap-3">
        <button type="submit" disabled={busy || !endpointId || !confirmed} className="rounded-md bg-slate-900 px-3 py-1.5 text-sm text-white disabled:opacity-40">
          {busy ? 'Sending…' : 'Send command'}
        </button>
        {msg && <span className={`text-sm ${msg.ok ? 'text-emerald-700' : 'text-red-700'}`}>{msg.text}</span>}
      </div>
    </form>
  );
}

function Commands({ endpointName, canAct, reload, onChanged }) {
  const [rows, setRows] = useState([]);
  const [error, setError] = useState(null);
  useEffect(() => {
    let alive = true;
    cachedFirst(fetchEnforcementCommands(), (r) => alive && setRows(r.commands)).catch((e) => alive && setError(e.message));
    return () => { alive = false; };
  }, [reload]);
  const cancel = async (c) => {
    try {
      await cancelCommand(c.endpoint_id, c.id);
      onChanged();
    } catch (err) {
      setError(err.message);
    }
  };
  if (error) return <p className="text-sm text-red-700">{error}</p>;
  return (
    <table className="w-full text-left text-sm">
      <thead className="text-xs text-slate-500"><tr><th>Requested</th><th>Endpoint</th><th>Command</th><th>Status</th><th>Result</th><th /></tr></thead>
      <tbody>
        {rows.length === 0 && <tr><td colSpan={6} className="py-2 text-slate-500">No remote enforcement commands.</td></tr>}
        {rows.map((c) => (
          <tr key={c.id} className="border-t border-slate-100">
            <td className="py-1">{when(c.requested_at)}</td>
            <td>{c.endpoints?.display_name || c.endpoints?.hostname || endpointName(c.endpoint_id)}</td>
            <td>{label(c.command_type)}</td>
            <td>{OPEN_COMMAND.has(c.status) ? <span className="text-amber-700">{label(c.status)} (not finished)</span> : <Badge status={c.status === 'completed' ? 'succeeded' : c.status} verified />}</td>
            <td className="text-xs text-slate-600">{c.result_code || c.result || ''}</td>
            <td>{canAct && c.status === 'pending' && <button type="button" onClick={() => cancel(c)} className="text-xs text-red-700 underline">Cancel</button>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function EnforcementCenterPage() {
  const { role } = useAuth();
  const canAct = role === 'admin' || role === 'super_admin';
  const { endpoints } = useEndpoints();
  const endpointName = useMemo(() => {
    const m = new Map(endpoints.map((e) => [e.id, e.display_name || e.hostname]));
    return (id) => m.get(id) || id;
  }, [endpoints]);
  const [days, setDays] = useState(7);
  const [filters, setFilters] = useState({ endpoint_id: '', status: '', action: '', origin: '', verified: '' });
  const [page, setPage] = useState(1);
  const [data, setData] = useState({ results: [], total: 0 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState(null);
  const [reload, setReload] = useState(0);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    cachedFirst(fetchEnforcementResults({ ...filters, page, pageSize: PAGE_SIZE }), (r) => {
      if (!alive) return;
      setData(r);
      setLoading(false);
    })
      .catch((e) => alive && setError(e.message))
      .finally(() => alive && setLoading(false));
    return () => { alive = false; };
  }, [filters, page, reload]);

  const pick = (key, values, render = label) => (
    <select value={filters[key]} onChange={(e) => { setPage(1); setFilters((f) => ({ ...f, [key]: e.target.value })); }} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
      <option value="">All {label(key)}</option>
      {values.map((v) => <option key={v} value={v}>{render(v)}</option>)}
    </select>
  );
  const totalPages = Math.max(1, Math.ceil((data.total || 0) / PAGE_SIZE));

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-lg font-semibold text-slate-900">Enforcement Center</h2>
        <button type="button" onClick={() => setReload((n) => n + 1)} className="rounded-md border border-slate-300 px-2 py-1 text-sm">Refresh</button>
      </div>
      <Overview days={days} setDays={setDays} reload={reload} />

      {canAct && <RemoteActionForm endpoints={endpoints} onIssued={() => setReload((n) => n + 1)} />}

      <section className="space-y-2">
        <h3 className="font-medium text-slate-900">Remote enforcement commands</h3>
        <Commands endpointName={endpointName} canAct={canAct} reload={reload} onChanged={() => setReload((n) => n + 1)} />
      </section>

      <section className="space-y-2">
        <h3 className="font-medium text-slate-900">Enforcement history</h3>
        <div className="flex flex-wrap gap-2">
          <select value={filters.endpoint_id} onChange={(e) => { setPage(1); setFilters((f) => ({ ...f, endpoint_id: e.target.value })); }} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
            <option value="">All endpoints</option>
            {endpoints.map((ep) => <option key={ep.id} value={ep.id}>{ep.display_name || ep.hostname}</option>)}
          </select>
          {pick('status', STATUSES)}
          {pick('action', ACTIONS)}
          {pick('origin', ORIGINS)}
          {pick('verified', ['true', 'false'], (v) => (v === 'true' ? 'verified' : 'not verified'))}
        </div>
        {error && <p className="text-sm text-red-700">{error}</p>}
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-slate-500"><tr><th>Completed</th><th>Endpoint</th><th>Module</th><th>Action</th><th>Target</th><th>Status</th><th>Code</th></tr></thead>
          <tbody>
            {loading && <tr><td colSpan={7} className="py-2 text-slate-500">Loading…</td></tr>}
            {!loading && data.results.length === 0 && <tr><td colSpan={7} className="py-2 text-slate-500">No enforcement results.</td></tr>}
            {!loading && data.results.map((r) => (
              <Fragment key={r.id}>
                <tr className="cursor-pointer border-t border-slate-100 hover:bg-slate-50" onClick={() => setExpanded(expanded === r.id ? null : r.id)}>
                  <td className="py-1">{when(r.completed_at)}</td>
                  <td>{r.endpoints?.display_name || r.endpoints?.hostname || endpointName(r.endpoint_id)}</td>
                  <td>{r.source_module}</td>
                  <td>{label(r.action)}</td>
                  <td className="max-w-xs truncate" title={r.target_id}>{label(r.target_type)}: {r.target_id}</td>
                  <td><Badge status={r.status} verified={r.verified} /></td>
                  <td className="text-xs text-slate-600">{r.result_code}</td>
                </tr>
                {expanded === r.id && <tr><td colSpan={7} className="bg-slate-50 p-3"><Detail id={r.id} /></td></tr>}
              </Fragment>
            ))}
          </tbody>
        </table>
        <div className="flex items-center gap-2 text-sm">
          <button type="button" disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="rounded border px-2 disabled:opacity-40">Prev</button>
          <span>Page {page} of {totalPages}</span>
          <button type="button" disabled={page >= totalPages} onClick={() => setPage((p) => p + 1)} className="rounded border px-2 disabled:opacity-40">Next</button>
        </div>
      </section>
    </div>
  );
}
