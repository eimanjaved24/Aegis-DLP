import { useState } from 'react';
import { Activity, BellRing, Ban, Check, CircleAlert, Clock, Monitor, PieChart, Search, ShieldAlert, TriangleAlert } from 'lucide-react';
import { useEndpoints } from '../hooks/useEndpoints';
import { ACTION_LABELS, SOURCE_LABELS, STATUS_LABELS } from '../components/incidentLabels';
import { Bars, CountUp, LineChart, RadialRings } from './charts';
import RangePicker from './RangePicker';
import { useReveal } from './useReveal';
import { useConsoleData } from './useConsoleData';

const RING_COLORS = ['var(--a1)', 'var(--a2)', 'var(--a3)', 'var(--a4)'];
const when = (iso) => new Date(iso).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });

// Small icon in front of each incident status badge.
const STATUS_ICONS = { open: CircleAlert, investigating: Search, resolved: Check };

function Kpi({ icon: Icon, color, label, value, sub, i, cls = '' }) {
  return (
    <div className={`ac-card ac-k ${cls}`.trim()} style={{ '--c': color, animationDelay: `${i * 70}ms` }}>
      <Icon aria-hidden="true" />
      <div>
        <p>{label}</p>
        <strong><CountUp to={value} /></strong> <small>{sub}</small>
      </div>
    </div>
  );
}

function Card({ cls, title, desc, icon: Icon, children }) {
  return (
    <div className={`ac-card ${cls}`}>
      <h2 className="ac-h2">{Icon && <Icon className="ac-hi" aria-hidden="true" />}{title}</h2>
      <p className="ac-d">{desc}</p>
      {children}
    </div>
  );
}

const Empty = ({ children }) => <p className="ac-empty">{children}</p>;

export default function ConsoleDashboard({ t }) {
  const on = useReveal();
  const { endpoints } = useEndpoints();
  const [range, setRange] = useState('auto');
  const { data, error, loading } = useConsoleData(range);
  const online = endpoints.filter((e) => e.status === 'online').length;

  // Top 3 sources as rings, the rest folded into "Other".
  const ringItems = [];
  if (data) {
    data.bySource.slice(0, 3).forEach(([k, v], i) => ringItems.push({ label: SOURCE_LABELS[k] || k, value: v, color: RING_COLORS[i] }));
    const rest = data.bySource.slice(3).reduce((a, [, v]) => a + v, 0);
    if (rest > 0) ringItems.push({ label: 'Other', value: rest, color: RING_COLORS[3] });
  }

  return (
    <div className="ac-pg">
      <h1 className="ac-h1">{t('Dashboard')} <span className="ac-live"><i />{t('Live')}</span></h1>
      <p className="ac-sub">{t('Live overview of endpoints, incidents and alerts.')}</p>
      <RangePicker value={range} onChange={setRange} />
      {data?.expanded && <p className="ac-note">No incidents in the last 14 days, so this shows the {data.rangeLabel}.</p>}
      {data?.truncated && <p className="ac-note">Showing the newest 1000 incidents.</p>}
      {error && <p className="ac-err">Some data failed to load: {error}</p>}

      <div className="ac-grid">
        <Kpi i={0} icon={Monitor} color="var(--ok)" label="Endpoints online" value={online} sub={`of ${endpoints.length}`} />
        <Kpi i={1} cls="crit" icon={ShieldAlert} color="var(--crit)" label="Open incidents" value={data?.open} sub={data ? `${data.investigating} investigating` : ''} />
        <Kpi i={2} icon={Ban} color="var(--a1)" label={data ? `Blocked, ${data.rangeLabel}` : 'Blocked'} value={data?.blockedTotal} sub={data ? `of ${data.total} incidents` : ''} />
        <Kpi i={3} icon={BellRing} color="var(--warn)" label="Unacknowledged alerts" value={data?.unacknowledged} sub="last 30 days" />
      </div>

      {loading && <Empty>Loading…</Empty>}
      {data && (
        <>
          <div className="ac-grid">
            <Card cls="ac-c8" icon={Activity} title={`Incidents, ${data.rangeLabel}`} desc={`All incidents vs those blocked${data.unit === 'week' ? ' (per week)' : ''}`}>
              {data.total === 0 ? (
                <Empty>No incidents in the {data.rangeLabel}.</Empty>
              ) : (
                <>
                  <LineChart on={on} labels={data.labels} series={[
                    { name: 'Incidents', values: data.detected, color: 'var(--a1)' },
                    { name: 'Blocked', values: data.blocked, color: 'var(--a2)' },
                  ]} />
                  <div className="ac-lg" style={{ justifyContent: 'center', gap: 18 }}>
                    <span><i style={{ background: 'var(--a1)' }} />Incidents</span>
                    <span><i style={{ background: 'var(--a2)' }} />Blocked</span>
                  </div>
                </>
              )}
            </Card>
            <Card cls="ac-c4" icon={PieChart} title="Incidents by source" desc={`Share of the ${data.rangeLabel}`}>
              {ringItems.length === 0 ? <Empty>No incidents yet.</Empty> : <RadialRings on={on} items={ringItems} />}
            </Card>
          </div>

          <div className="ac-grid">
            <Card cls="ac-c4" icon={TriangleAlert} title="Alerts by severity" desc="Last 30 days">
              <Bars on={on} items={[
                { label: 'Critical', value: data.severity.critical, color: 'var(--crit)' },
                { label: 'Warning', value: data.severity.warning, color: 'var(--warn)' },
                { label: 'Info', value: data.severity.info, color: 'var(--med)' },
              ]} />
            </Card>
            <Card cls="ac-c8" icon={Clock} title="Recent incidents" desc="Newest first">
              {data.recent.length === 0 ? (
                <Empty>No incidents recorded.</Empty>
              ) : (
                <div className="ac-ov">
                  <table className="ac-table">
                    <thead><tr><th>Status</th><th>Source</th><th>Finding</th><th>Host</th><th>Action</th><th>When</th></tr></thead>
                    <tbody>
                      {data.recent.map((r, i) => (
                        <tr key={r.id} style={{ animationDelay: `${250 + i * 70}ms` }}>
                          <td>
                            <span className={`ac-st ${r.status}`}>
                              {(() => { const SI = STATUS_ICONS[r.status]; return SI ? <SI aria-hidden="true" /> : null; })()}
                              {STATUS_LABELS[r.status] || r.status}
                            </span>
                          </td>
                          <td style={{ color: 'var(--a1)' }}>{SOURCE_LABELS[r.source] || r.source}</td>
                          <td>{r.summary}</td>
                          <td style={{ color: 'var(--mute)' }}>{r.endpoints?.hostname || '—'}</td>
                          <td><span className={`ac-bd ${r.action_taken}`}>{ACTION_LABELS[r.action_taken] || r.action_taken}</span></td>
                          <td style={{ color: 'var(--mute)', whiteSpace: 'nowrap' }}>{when(r.created_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          </div>
        </>
      )}
    </div>
  );
}