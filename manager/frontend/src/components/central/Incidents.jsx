import { useCallback, useState } from 'react';
import IncidentExplanation from '../IncidentExplanation';
import { fetchCentralIncident, fetchCentralIncidents } from '../../lib/centralApi';
import {
  ATTRIBUTION_HINT, ATTRIBUTION_LABEL, ATTRIBUTION_STYLE, HISTORY_LABEL, IDENTITY_LABEL, MODULE_LABEL, SEVERITIES, SEVERITY_LABEL, SEVERITY_STYLE,
  STATUS_LABEL, STATUS_STYLE, STRENGTH_LABEL, STRENGTH_STYLE, confirmedVsInferred, fmtTime, label, linkLabel, roleLabel, shortId,
} from '../../lib/centralView';
import { Badge, Card, Empty, ErrorBox, Loading, Table, useLoad, usePaged } from './ui';

const input = 'rounded-md border border-slate-300 px-2 py-1.5 text-sm';

export default function Incidents({ selected, onSelect }) {
  return selected ? <IncidentDetail id={selected} onBack={() => onSelect(null)} /> : <IncidentList onSelect={onSelect} />;
}

function IncidentList({ onSelect }) {
  const [status, setStatus] = useState('');
  const [minSeverity, setMinSeverity] = useState('');
  const fetcher = useCallback((q) => fetchCentralIncidents(q), []);
  const { rows, next, loading, error, more, retry } = usePaged(fetcher, { status, min_severity: minSeverity, limit: 25 });
  return (
    <div className="space-y-3">
      <p className="text-xs text-slate-400">
        A correlated incident groups events from different sources that the engine linked together. It sits beside the incidents each source creates on its own; those are unchanged.
      </p>
      <div className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3">
        <label className="flex flex-col gap-1 text-xs text-slate-500">Status
          <select value={status} onChange={(e) => setStatus(e.target.value)} className={input}>
            <option value="">All</option>
            {Object.entries(STATUS_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-slate-500">Severity from
          <select value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)} className={input}>
            <option value="">Any</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
          </select>
        </label>
      </div>
      {error && <ErrorBox message={error} onRetry={retry} />}
      {!error && !loading && rows.length === 0 && <Empty>No correlated incidents.</Empty>}
      {rows.length > 0 && (
        <Table head={['Severity', 'Confidence', 'Status', 'What happened', 'Device', 'Sources', 'Patterns / events', 'Updated']}>
          {rows.map((r) => (
            <tr key={r.incident_id} onClick={() => onSelect(r.incident_id)} className="cursor-pointer hover:bg-slate-50">
              <td className="px-3 py-2"><Badge className={SEVERITY_STYLE[r.severity]}>{SEVERITY_LABEL[r.severity]}</Badge></td>
              <td className="px-3 py-2"><Badge className={STRENGTH_STYLE[r.strength]}>{STRENGTH_LABEL[r.strength]}</Badge></td>
              <td className="px-3 py-2"><Badge className={STATUS_STYLE[r.status]}>{STATUS_LABEL[r.status] || r.status}</Badge>{r.reopen_count > 0 && <span className="ml-1 text-xs text-slate-500">reopened {r.reopen_count}×</span>}</td>
              <td className="px-3 py-2">{r.summary}</td>
              <td className="px-3 py-2">{r.hostname || '—'}</td>
              <td className="px-3 py-2">{(r.sources || []).map((s) => label(MODULE_LABEL, s)).join(', ')}</td>
              <td className="px-3 py-2">{r.group_count} / {r.events_total}</td>
              <td className="whitespace-nowrap px-3 py-2">{fmtTime(r.updated_at)}</td>
            </tr>
          ))}
        </Table>
      )}
      {loading && <Loading />}
      {next && !loading && <button type="button" onClick={more} className="rounded-md border border-slate-300 px-3 py-1.5 text-sm hover:bg-slate-50">Load more</button>}
    </div>
  );
}

function IncidentDetail({ id, onBack }) {
  const { data: d, loading, error, retry } = useLoad(() => fetchCentralIncident(id), [id]);
  return (
    <div className="space-y-3">
      <button type="button" onClick={onBack} className="text-sm text-slate-500 hover:text-slate-800">← All correlated incidents</button>
      {loading && <Loading />}
      {error && <ErrorBox message={error} onRetry={retry} />}
      {d && (
        <>
          <Card>
            <h3 className="text-base font-semibold text-slate-900">{d.incident.summary}</h3>
            <p className="mt-1 flex flex-wrap items-center gap-2 text-sm">
              <Badge className={SEVERITY_STYLE[d.severity.level]}>{SEVERITY_LABEL[d.severity.level]} severity</Badge>
              <Badge className={STRENGTH_STYLE[d.severity.strength]}>{STRENGTH_LABEL[d.severity.strength]} confidence</Badge>
              <Badge className={STATUS_STYLE[d.incident.status]}>{STATUS_LABEL[d.incident.status] || d.incident.status}</Badge>
              <span className="text-xs text-slate-500">Opened {fmtTime(d.incident.created_at)} · updated {fmtTime(d.incident.updated_at)}</span>
            </p>
            {d.incident.resolution_note && <p className="mt-1 text-sm text-slate-600">Analyst note: {d.incident.resolution_note}</p>}
          </Card>

          <IncidentExplanation incidentId={id} />

          <div className="grid gap-3 md:grid-cols-2">
            <Card title="How the severity was decided">
              <ol className="list-decimal space-y-0.5 pl-5 text-sm">
                {d.severity.reasons.map((r, i) => <li key={i}>{r.detail} {r.severity && <Badge className={SEVERITY_STYLE[r.severity]}>{SEVERITY_LABEL[r.severity]}</Badge>}</li>)}
              </ol>
              <p className="mt-1 text-xs text-slate-500">Who the user is does not change severity.</p>
            </Card>
            <Card title="Device and users">
              <p className="text-sm">Device: <b>{d.context.device?.hostname || 'unknown'}</b>{' '}
                <span className="text-xs text-slate-500">importance: {d.context.device?.criticality || 'not set'} (entered by an administrator)</span></p>
              <ul className="mt-1 space-y-1 text-sm">
                {d.context.users.length === 0 && <li className="text-slate-500">No event names a user.</li>}
                {d.context.users.map((u) => (
                  <li key={u.user_id}>{u.user_id}{' '}
                    <Badge className={ATTRIBUTION_STYLE[u.attribution]} title={ATTRIBUTION_HINT[u.attribution]}>{ATTRIBUTION_LABEL[u.attribution]}</Badge>{' '}
                    <span className="text-xs text-slate-500">behaviour risk (UEBA): {u.ueba_risk_level || 'none yet'}</span></li>
                ))}
              </ul>
            </Card>
          </div>

          {d.groups.map((g) => <Pattern key={g.group_id} g={g} />)}

          <Card title="What happened to this incident">
            <ol className="space-y-1 text-sm">
              {d.history.map((h, i) => (
                <li key={i}>{fmtTime(h.at)} · {HISTORY_LABEL[h.kind] || h.kind}{h.rule_id ? ` (${label({}, h.rule_id)})` : ''}
                  {h.kind === 'escalated' && ` from ${h.from_severity} to ${h.to_severity}`}{h.notified && <span className="ml-1 text-xs text-slate-500">· notification sent</span>}</li>
              ))}
            </ol>
          </Card>
        </>
      )}
    </div>
  );
}

function Pattern({ g }) {
  const facts = confirmedVsInferred(g);
  return (
    <Card>
      <h4 className="text-sm font-semibold text-slate-900">{g.title}</h4>
      <p className="mt-0.5 flex flex-wrap items-center gap-2 text-sm">
        <Badge className={STRENGTH_STYLE[g.strength]}>{STRENGTH_LABEL[g.strength]} · {g.confidence_score}/100</Badge>
        <span className="text-xs text-slate-500">Rule {g.rule_id} v{g.rule_version} · {g.events_total} events · changed {g.revision}×</span>
      </p>
      <p className="mt-1 text-sm">{g.summary}</p>

      <div className="mt-2 grid gap-3 md:grid-cols-2">
        <div>
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Why these events were linked</p>
          <ul className="mt-1 space-y-0.5 text-sm">
            {g.score.breakdown.map((b, i) => <li key={i}><b>{b.points > 0 ? `+${b.points}` : b.points}</b> {linkLabel(b.basis)}<span className="text-slate-500"> — {b.detail}</span></li>)}
          </ul>
          {g.score.limits.length > 0 && <ul className="mt-1 list-disc pl-5 text-xs text-amber-800">{g.score.limits.map((l, i) => <li key={i}>{l}</li>)}</ul>}
        </div>
        <div className="text-sm">
          <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Confirmed and inferred</p>
          <p className="mt-1">Identity: <b>{IDENTITY_LABEL[facts.identity] || facts.identity}</b>. <span className="text-xs text-slate-500">{g.identity_note}</span></p>
          {facts.confirmed.length > 0 && <ul className="mt-1 list-disc pl-5 text-emerald-800">{facts.confirmed.map((x, i) => <li key={i}>{x}</li>)}</ul>}
          {facts.inferred.length > 0 && <ul className="mt-1 list-disc pl-5 text-amber-800">{facts.inferred.map((x, i) => <li key={i}>{x}</li>)}</ul>}
          {facts.notKnown.length > 0 && <details className="mt-1 text-xs text-slate-500"><summary>What this rule cannot know</summary><ul className="list-disc pl-5">{facts.notKnown.map((x, i) => <li key={i}>{x}</li>)}</ul></details>}
        </div>
      </div>

      <p className="mt-3 text-xs font-medium uppercase tracking-wide text-slate-500">Evidence timeline</p>
      <Table head={['#', 'Time', 'Step', 'Source / event', 'User', 'Linked by', 'Original record']}>
        {g.evidence.map((e) => (
          <tr key={e.event.event_id}>
            <td className="px-3 py-2">{e.sequence_no}</td>
            <td className="whitespace-nowrap px-3 py-2">{fmtTime(e.event.event_timestamp)}{e.late && <Badge className="ml-1 bg-slate-100 text-slate-600" title="Arrived after the pattern was first found">late</Badge>}</td>
            <td className="px-3 py-2">{roleLabel(e.role)}{e.note && <span className="block text-xs text-slate-500">{e.note}</span>}</td>
            <td className="px-3 py-2">{label(MODULE_LABEL, e.event.source_module)} · {e.event.event_type}</td>
            <td className="px-3 py-2">{e.event.user_id || <span className="text-slate-400">not named</span>}{' '}
              <Badge className={ATTRIBUTION_STYLE[e.event.user_attribution]} title={ATTRIBUTION_HINT[e.event.user_attribution]}>{ATTRIBUTION_LABEL[e.event.user_attribution]}</Badge></td>
            <td className="px-3 py-2 text-xs">{(e.link_basis || []).map(linkLabel).join(', ') || '—'}</td>
            <td className="px-3 py-2 text-xs text-slate-500">{e.event.source_table} / {shortId(e.event.source_row_id)}</td>
          </tr>
        ))}
      </Table>
      {g.not_listed > 0 && <p className="mt-1 text-xs text-slate-500">{g.not_listed} more related events are counted but not listed.</p>}
    </Card>
  );
}
