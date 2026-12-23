import { useCallback, useState } from 'react';
import { fetchCentralTimeline } from '../../lib/centralApi';
import {
  ATTRIBUTION_HINT, ATTRIBUTION_LABEL, ATTRIBUTION_STYLE, EMPTY_TIMELINE_FILTERS, MODULE_LABEL, SEVERITIES, SEVERITY_LABEL, SEVERITY_STYLE,
  fmtTime, label, timelineQuery,
} from '../../lib/centralView';
import EventDetail from './EventDetail';
import { Badge, Empty, ErrorBox, Loading, Table, usePaged } from './ui';

const input = 'rounded-md border border-slate-300 px-2 py-1.5 text-sm';

// Every source on one timeline, newest first.
export default function Timeline({ onOpenIncident }) {
  const [form, setForm] = useState(EMPTY_TIMELINE_FILTERS);
  const [applied, setApplied] = useState(EMPTY_TIMELINE_FILTERS);
  const [open, setOpen] = useState(null);
  const fetcher = useCallback((q) => fetchCentralTimeline(q), []);
  const { rows, next, loading, error, more, retry } = usePaged(fetcher, { ...timelineQuery(applied), limit: 50 });
  const field = (name, text, el) => <label className="flex flex-col gap-1 text-xs text-slate-500">{text}{el}</label>;
  return (
    <div className="space-y-3">
      <form onSubmit={(e) => { e.preventDefault(); setApplied(form); }} className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3">
        {field('from', 'From', <input type="date" value={form.from} onChange={(e) => setForm({ ...form, from: e.target.value })} className={input} />)}
        {field('to', 'To', <input type="date" value={form.to} onChange={(e) => setForm({ ...form, to: e.target.value })} className={input} />)}
        {field('source', 'Source', (
          <select value={form.source_module} onChange={(e) => setForm({ ...form, source_module: e.target.value })} className={input}>
            <option value="">All</option>
            {Object.entries(MODULE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        ))}
        {field('severity', 'Severity from', (
          <select value={form.min_severity} onChange={(e) => setForm({ ...form, min_severity: e.target.value })} className={input}>
            <option value="">Any</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
          </select>
        ))}
        {field('attribution', 'User identity', (
          <select value={form.attribution} onChange={(e) => setForm({ ...form, attribution: e.target.value })} className={input}>
            <option value="">Any</option>
            {Object.entries(ATTRIBUTION_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        ))}
        {field('user', 'User', <input value={form.user_id} onChange={(e) => setForm({ ...form, user_id: e.target.value })} placeholder={'DOMAIN\\name'} className={`${input} w-40`} />)}
        <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">Apply</button>
        <button type="button" onClick={() => { setForm(EMPTY_TIMELINE_FILTERS); setApplied(EMPTY_TIMELINE_FILTERS); }} className="text-sm text-slate-500 underline">Reset</button>
      </form>

      {open && <EventDetail id={open} onClose={() => setOpen(null)} onOpenIncident={onOpenIncident} />}
      {error && <ErrorBox message={error} onRetry={retry} />}
      {!error && !loading && rows.length === 0 && <Empty>No events match. The last 24 hours are shown when no dates are set.</Empty>}
      {rows.length > 0 && (
        <Table head={['Time', 'Source', 'Event', 'Device', 'User', 'Severity', 'Category', 'Related']}>
          {rows.map((r) => (
            <tr key={r.event_id} onClick={() => setOpen(r.event_id)} className="cursor-pointer hover:bg-slate-50">
              <td className="whitespace-nowrap px-3 py-2">{fmtTime(r.event_timestamp)}</td>
              <td className="px-3 py-2">{label(MODULE_LABEL, r.source_module)}</td>
              <td className="px-3 py-2">{r.event_type}</td>
              <td className="px-3 py-2">{r.hostname || '—'}</td>
              <td className="px-3 py-2">
                {r.user_id || <span className="text-slate-400">not named</span>}{' '}
                <Badge className={ATTRIBUTION_STYLE[r.user_attribution]} title={ATTRIBUTION_HINT[r.user_attribution]}>{ATTRIBUTION_LABEL[r.user_attribution]}</Badge>
              </td>
              <td className="px-3 py-2">{r.severity ? <Badge className={SEVERITY_STYLE[r.severity]}>{SEVERITY_LABEL[r.severity]}</Badge> : <span className="text-slate-400">pending</span>}</td>
              <td className="px-3 py-2">{r.security_category ? label({}, r.security_category) : '—'}</td>
              <td className="px-3 py-2">{Number(r.group_count) > 0 ? `${r.group_count} pattern(s)` : '—'}</td>
            </tr>
          ))}
        </Table>
      )}
      {loading && <Loading />}
      {next && !loading && <button type="button" onClick={more} className="rounded-md border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-50">Load more</button>}
    </div>
  );
}
