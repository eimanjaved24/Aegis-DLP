import { fetchCentralEvent } from '../../lib/centralApi';
import {
  ATTRIBUTION_HINT, ATTRIBUTION_LABEL, ATTRIBUTION_STYLE, MODULE_LABEL, SEVERITY_LABEL, SEVERITY_STYLE, STRENGTH_LABEL, STRENGTH_STYLE,
  fmtTime, label, shortId,
} from '../../lib/centralView';
import { Badge, Card, ErrorBox, Loading, useLoad } from './ui';

// One event: what it is, why it got its severity, what the engine added, and where it came from.
export default function EventDetail({ id, onClose, onOpenIncident }) {
  const { data: d, loading, error, retry } = useLoad(() => fetchCentralEvent(id), [id]);
  return (
    <div className="space-y-3 rounded-lg border border-slate-300 bg-slate-50 p-3" role="region" aria-label="Event detail">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-800">Event {shortId(id)}</h3>
        <button type="button" onClick={onClose} className="text-sm text-slate-500 hover:text-slate-800">Close</button>
      </div>
      {loading && <Loading />}
      {error && <ErrorBox message={error} onRetry={retry} />}
      {d && (() => {
        const e = d.event;
        const snap = d.enrichment?.snapshot;
        return (
          <>
            <Card>
              <p className="text-sm"><b>{e.event_type}</b> from {label(MODULE_LABEL, e.source_module)} on <b>{d.hostname || 'an unknown device'}</b> at {fmtTime(e.event_timestamp)}</p>
              <p className="mt-1 flex flex-wrap items-center gap-2 text-sm">
                {e.severity && <Badge className={SEVERITY_STYLE[e.severity]}>{SEVERITY_LABEL[e.severity]}</Badge>}
                <span>User: <b>{e.user_id || 'not named'}</b></span>
                <Badge className={ATTRIBUTION_STYLE[e.user_attribution]} title={ATTRIBUTION_HINT[e.user_attribution]}>{ATTRIBUTION_LABEL[e.user_attribution]}</Badge>
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Original record: {d.source_reference.table} / {shortId(d.source_reference.row_id)} (kept unchanged for investigation).
              </p>
            </Card>
            {d.classification && (
              <Card title="Why it got this severity">
                <p className="text-xs text-slate-500">
                  {label({}, d.classification.security_category)} · {label({}, d.classification.threat_type)} · data: {label({}, d.classification.data_sensitivity)} · policy: {label({}, d.classification.policy_violation)}
                  {' '}· confidence {d.classification.confidence}, evidence {d.classification.evidence_quality}
                </p>
                <ol className="mt-1 list-decimal space-y-0.5 pl-5 text-sm">
                  {(d.classification.explanation || []).map((s, i) => <li key={i}>{s.detail}{s.severity ? <> <Badge className={SEVERITY_STYLE[s.severity]}>{SEVERITY_LABEL[s.severity]}</Badge></> : null}</li>)}
                </ol>
              </Card>
            )}
            {snap && (
              <Card title="Context the engine added">
                <ul className="space-y-0.5 text-sm">
                  {snap.device && <li>Device: {snap.device.hostname} <span className="text-xs text-slate-500">(as recorded at the time)</span></li>}
                  {snap.group && <li>Group: {snap.group.name}</li>}
                  {snap.asset && <li>Device importance: <b>{snap.asset.criticality || 'not set'}</b>, department {snap.asset.department || 'not set'} <span className="text-xs text-slate-500">(entered by an administrator)</span></li>}
                  {snap.user && snap.user.attribution === 'inferred' && <li>Likely user: {snap.user.user_name} <Badge className={ATTRIBUTION_STYLE.inferred}>Inferred</Badge> <span className="text-xs text-slate-500">({String(snap.user.basis).replace(/_/g, ' ')}, {snap.user.confidence} confidence)</span></li>}
                  {snap.application && <li>Application publisher: {snap.application.publisher}</li>}
                  {snap.domain_reputation && <li>Destination is on a blocklist ({snap.domain_reputation.list})</li>}
                </ul>
                {(snap.unavailable || []).length > 0 && <p className="mt-1 text-xs text-slate-500">Not available: {snap.unavailable.map((x) => x.replace(/_/g, ' ')).join(', ')}.</p>}
              </Card>
            )}
            {d.groups.length > 0 && (
              <Card title="Related activity">
                <ul className="space-y-1 text-sm">
                  {d.groups.map((g) => (
                    <li key={g.group_id}>{g.title} <Badge className={STRENGTH_STYLE[g.strength]}>{STRENGTH_LABEL[g.strength]}</Badge> <span className="text-xs text-slate-500">as {String(g.role).replace(/_/g, ' ')}</span></li>
                  ))}
                </ul>
                {d.incident_ids.map((i) => (
                  <button key={i} type="button" onClick={() => onOpenIncident(i)} className="mt-2 text-sm font-medium text-slate-900 underline">Open correlated incident {shortId(i)}</button>
                ))}
              </Card>
            )}
            {d.ueba && <p className="text-xs text-slate-500">UEBA holds this event too (risk level for this user: {d.ueba.user_risk_level || 'none yet'}). The central engine adds no risk to UEBA.</p>}
          </>
        );
      })()}
    </div>
  );
}
