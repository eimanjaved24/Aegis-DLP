import { useCallback, useEffect, useMemo, useState } from 'react';
import { useAuth } from '../hooks/useAuth';
import UebaRiskScores from './UebaRiskScores';
import UebaRiskSettings from './UebaRiskSettings';
import UebaRiskEscalations from './UebaRiskEscalations';
import { useEndpoints } from '../hooks/useEndpoints';
import {
  fetchUebaAlerts, fetchUebaAnomalies, fetchUebaEvents, fetchUebaOverview, fetchUebaRiskHistory, fetchUebaRiskUsers,
  fetchUebaSessions, fetchUebaUserSummary, transitionUebaAlert,
} from '../lib/api';
import { cachedFirst } from '../lib/cache';
import {
  ACTIVITY_CATEGORIES, ALERT_RESOLUTIONS, ALERT_SEVERITIES, ALERT_STATUSES, ANOMALY_LEVELS, CATEGORY_LABELS, CONFIDENCE_HINT,
  CONFIDENCE_STYLE, EMPTY_TIMELINE_FILTERS, END_STATUS_LABELS, RISK_LEVELS, RISK_LEVEL_STYLE, compactQuery, dayToIso, eventLabel,
  formatDuration, identityConfidence, label, timelineQueries,
} from '../lib/uebaView';

// UEBA: behaviour risk per user, anomalies, behavioural alerts and the
// activity timeline (sessions, application use, devices). Readable by admin,
// auditor and super_admin (the server returns 403 to anyone else); alert
// actions by admin and super_admin only.
const SECTIONS = [
  ['overview', 'Overview'],
  ['users', 'Risk by user'], ['scores', 'Risk scores'], ['escalations', 'Risk escalations'], ['settings', 'Risk settings'],
  ['anomalies', 'Anomalies'],
  ['alerts', 'Alerts'],
  ['timeline', 'Activity timeline'],
];
const ALERT_WRITE_ROLES = new Set(['admin', 'super_admin']);
const fmt = (t) => (t ? new Date(t).toLocaleString() : '—');

// Loads a keyset-paginated list; `more` appends the next page.
function usePaged(fetcher, query) {
  const key = JSON.stringify(query);
  const [state, setState] = useState({ rows: [], next: null, loading: true, error: null });
  const [reload, setReload] = useState(0);
  useEffect(() => {
    let alive = true;
    setState((s) => ({ ...s, loading: true, extended: false, error: null }));
    // `extended`: more pages were added while this was loading; keep them.
    cachedFirst(fetcher(JSON.parse(key)), (r) => alive && setState((s) => (s.extended ? s : { rows: r.data || [], next: r.next_cursor || null, loading: false, error: null })))
      .catch((e) => alive && setState({ rows: [], next: null, loading: false, error: e.message }));
    return () => { alive = false; };
  }, [fetcher, key, reload]);
  const more = useCallback(() => {
    if (!state.next) return;
    setState((s) => ({ ...s, loading: true, extended: true }));
    fetcher({ ...JSON.parse(key), cursor: state.next })
      .then((r) => setState((s) => ({ rows: [...s.rows, ...(r.data || [])], next: r.next_cursor || null, loading: false, error: null, extended: true })))
      .catch((e) => setState((s) => ({ ...s, loading: false, error: e.message })));
  }, [fetcher, key, state.next]);
  return { ...state, more, retry: () => setReload((n) => n + 1) };
}

export default function UebaPage() {
  const [section, setSection] = useState('overview');
  const [user, setUser] = useState(null);
  return (
    <div className="space-y-3">
      <h2 className="text-lg font-semibold text-slate-900">User Behaviour Analytics</h2>
      <p className="text-xs text-slate-400">
        Risk scores, anomalies and alerts come from each user{"'"}s own baseline. They are leads for investigation, not proof of wrongdoing.
        Activity marked <i>inferred</i> was attributed from context (for USB devices: the user of the unlocked console session);
        <i> device-level</i> activity has no user.
      </p>
      <div className="flex flex-wrap gap-1 border-b border-slate-200">
        {SECTIONS.map(([id, text]) => (
          <button key={id} type="button" onClick={() => setSection(id)} aria-pressed={section === id}
            className={`px-3 py-2 text-sm ${section === id ? 'border-b-2 border-slate-900 font-medium text-slate-900' : 'text-slate-500 hover:text-slate-800'}`}>
            {text}
          </button>
        ))}
      </div>
      {section === 'overview' && <Overview onUser={setUser} />}
      {section === 'users' && <RiskUsers onUser={setUser} />}
      {section === 'scores' && <UebaRiskScores />}
      {section === 'escalations' && <UebaRiskEscalations />}
      {section === 'settings' && <UebaRiskSettings />}
      {section === 'anomalies' && <Anomalies onUser={setUser} />}
      {section === 'alerts' && <Alerts onUser={setUser} />}
      {section === 'timeline' && <Timeline />}
      {user && <UserDetail userId={user} onClose={() => setUser(null)} />}
    </div>
  );
}

// ---------------------------------------------------------------------------

function Overview({ onUser }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);
  const [reload, setReload] = useState(0);
  const top = usePaged(fetchUebaRiskUsers, useMemo(() => ({ level: 'high,critical', limit: 10 }), []));
  useEffect(() => {
    let alive = true;
    setError(null);
    cachedFirst(fetchUebaOverview({ trend_days: 30 }), (d) => alive && setData(d)).catch((e) => alive && setError(e.message));
    return () => { alive = false; };
  }, [reload]);
  if (error) return <ErrorLine what="the UEBA overview" error={error} onRetry={() => setReload((n) => n + 1)} />;
  if (!data) return <p className="text-sm text-slate-400">Loading…</p>;
  const maxTrend = Math.max(1, ...(data.trend || []).map((d) => (d.high || 0) + (d.critical || 0)));
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        {RISK_LEVELS.slice().reverse().map((l) => (
          <Tile key={l} title={`${label(l)} risk users`} value={data.levels?.[l] ?? 0} tone={RISK_LEVEL_STYLE[l]} />
        ))}
        <Tile title="Users scored" value={data.users?.scored ?? 0} hint={`${data.users?.insufficient_data ?? 0} without enough history yet`} />
        <Tile title="Open alerts" value={data.open_alerts?.total ?? 0} hint={`${data.open_alerts?.critical ?? 0} critical, ${data.open_alerts?.high ?? 0} high`} />
        <Tile title="Persistent anomalies" value={data.active_episodes?.persistent ?? 0} hint={`${data.active_episodes?.tracking ?? 0} being tracked`} />
        <Tile title="Newest score" value={data.users?.newest_as_of ? new Date(data.users.newest_as_of).toLocaleDateString() : '—'}
          hint={data.users?.stale_config ? `${data.users.stale_config} scored under an older configuration` : undefined} />
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-3">
        <h3 className="mb-2 text-sm font-medium text-slate-700">High and critical users per day (last {data.trend_days} days)</h3>
        {(data.trend || []).length === 0 ? <p className="text-sm text-slate-400">No scores yet.</p> : (
          <div className="flex h-24 items-end gap-0.5" role="img" aria-label="High and critical risk users per day">
            {data.trend.map((d) => {
              const total = (d.high || 0) + (d.critical || 0);
              return (
                <div key={d.day} className="flex flex-1 flex-col justify-end" title={`${d.day}: ${d.critical || 0} critical, ${d.high || 0} high`}>
                  <div className="bg-red-500" style={{ height: `${((d.critical || 0) / maxTrend) * 88}px` }} />
                  <div className="bg-orange-400" style={{ height: `${((d.high || 0) / maxTrend) * 88}px` }} />
                  {total === 0 && <div className="h-px bg-slate-200" />}
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div>
        <h3 className="mb-2 text-sm font-medium text-slate-700">Highest-risk users</h3>
        <RiskTable state={top} onUser={onUser} empty="No high or critical risk users." />
      </div>
    </div>
  );
}

function Tile({ title, value, hint, tone }) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-3">
      <p className="text-xs text-slate-500">{title}</p>
      <p className={`mt-1 inline-block rounded px-1.5 text-2xl font-semibold ${tone || 'text-slate-900'}`}>{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-400">{hint}</p>}
    </div>
  );
}

// ---------------------------------------------------------------------------

function RiskUsers({ onUser }) {
  const [levels, setLevels] = useState([]);
  const [minScore, setMinScore] = useState('');
  const query = useMemo(() => compactQuery({ level: levels, min_score: minScore, limit: 50 }), [levels, minScore]);
  const state = usePaged(fetchUebaRiskUsers, query);
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3">
        <Field label="Risk level">
          <div className="flex gap-2">
            {RISK_LEVELS.map((l) => (
              <label key={l} className="flex items-center gap-1 text-sm">
                <input type="checkbox" checked={levels.includes(l)}
                  onChange={(e) => setLevels((v) => (e.target.checked ? [...v, l] : v.filter((x) => x !== l)))} />
                {label(l)}
              </label>
            ))}
          </div>
        </Field>
        <Field label="Minimum score">
          <input type="number" min={0} max={100} value={minScore} onChange={(e) => setMinScore(e.target.value)}
            className="w-24 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />
        </Field>
      </div>
      <RiskTable state={state} onUser={onUser} empty="No users match these filters." />
    </div>
  );
}

function RiskTable({ state, onUser, empty }) {
  return (
    <Table
      head={['User', 'Score', 'Level', 'Since', 'Change', 'Scored']}
      state={state}
      empty={empty}
      what="risk scores"
      row={(r) => (
        <tr key={r.user_id} className="cursor-pointer hover:bg-slate-50" onClick={() => onUser(r.user_id)}>
          <Td><span className="font-mono text-xs">{r.user_id}</span></Td>
          <Td>{r.status === 'insufficient_data' ? <span className="text-slate-400">not enough history</span> : r.score}</Td>
          <Td><Badge tone={RISK_LEVEL_STYLE[r.risk_level]}>{label(r.risk_level) || '—'}</Badge></Td>
          <Td>{fmt(r.level_since)}</Td>
          <Td>{r.previous_score === null || r.previous_score === undefined ? '—' : `${r.score - r.previous_score > 0 ? '+' : ''}${r.score - r.previous_score}`}</Td>
          <Td>{fmt(r.as_of)}</Td>
        </tr>
      )}
    />
  );
}

// ---------------------------------------------------------------------------

function Anomalies({ onUser }) {
  const [f, setF] = useState({ user_id: '', level: '', family: '', from: '', to: '' });
  const [applied, setApplied] = useState(f);
  const query = useMemo(() => compactQuery({
    user_id: applied.user_id.trim(), level: applied.level, family: applied.family,
    from: dayToIso(applied.from), to: dayToIso(applied.to, true), limit: 100,
  }), [applied]);
  const state = usePaged(fetchUebaAnomalies, query);
  return (
    <div className="space-y-3">
      <FilterBar onApply={() => setApplied({ ...f })}>
        <Field label="User"><TextInput value={f.user_id} onChange={(v) => setF((x) => ({ ...x, user_id: v }))} placeholder={'DOMAIN\\user'} /></Field>
        <Field label="Level"><Select value={f.level} onChange={(v) => setF((x) => ({ ...x, level: v }))} options={ANOMALY_LEVELS} /></Field>
        <Field label="Activity"><TextInput value={f.family} onChange={(v) => setF((x) => ({ ...x, family: v }))} placeholder="e.g. file_access" /></Field>
        <DateRange f={f} setF={setF} />
      </FilterBar>
      <Table
        head={['When', 'User', 'Activity', 'Level', 'Observed / usual', 'Why']}
        state={state}
        what="anomalies"
        empty="No anomalies in this window (default: the last 7 days)."
        row={(a) => (
          <tr key={a.id}>
            <Td>{fmt(a.occurred_at)}</Td>
            <Td><UserLink id={a.user_id} onUser={onUser} /></Td>
            <Td>{label(a.activity_type)}</Td>
            <Td><Badge tone={a.anomaly_level === 'ANOMALOUS' ? 'bg-red-100 text-red-800' : 'bg-amber-100 text-amber-800'}>{label(a.anomaly_level?.toLowerCase())}</Badge></Td>
            <Td>{a.observed_value} / {a.baseline_mean === null ? '—' : Number(a.baseline_mean).toFixed(1)}</Td>
            <Td><span className="text-xs text-slate-600">{a.reason || '—'}</span></Td>
          </tr>
        )}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------

function Alerts({ onUser }) {
  const { role } = useAuth();
  const canAct = ALERT_WRITE_ROLES.has(role);
  const [f, setF] = useState({ status: 'open', severity: '', user_id: '' });
  const [applied, setApplied] = useState(f);
  const [actionError, setActionError] = useState(null);
  const query = useMemo(() => compactQuery({ status: applied.status, severity: applied.severity, user_id: applied.user_id.trim(), limit: 100 }), [applied]);
  const state = usePaged(fetchUebaAlerts, query);

  async function act(alert, action) {
    let body = {};
    if (action === 'resolve') {
      const resolution = window.prompt(`Resolution (${ALERT_RESOLUTIONS.join(', ')}):`, 'true_positive');
      if (!resolution) return;
      if (!ALERT_RESOLUTIONS.includes(resolution)) {
        setActionError(`Resolution must be one of: ${ALERT_RESOLUTIONS.join(', ')}.`);
        return;
      }
      body = { resolution };
    }
    setActionError(null);
    try {
      await transitionUebaAlert(alert.id, action, body);
      state.retry();
    } catch (e) {
      setActionError(e.message);
    }
  }

  return (
    <div className="space-y-3">
      <FilterBar onApply={() => setApplied({ ...f })}>
        <Field label="Status"><Select value={f.status} onChange={(v) => setF((x) => ({ ...x, status: v }))} options={ALERT_STATUSES} /></Field>
        <Field label="Severity"><Select value={f.severity} onChange={(v) => setF((x) => ({ ...x, severity: v }))} options={ALERT_SEVERITIES} /></Field>
        <Field label="User"><TextInput value={f.user_id} onChange={(v) => setF((x) => ({ ...x, user_id: v }))} placeholder={'DOMAIN\\user'} /></Field>
      </FilterBar>
      {actionError && <p className="text-sm text-red-600">{actionError}</p>}
      <Table
        head={['Last seen', 'User', 'Alert', 'Severity', 'Status', ...(canAct ? ['Actions'] : [])]}
        state={state}
        what="alerts"
        empty="No alerts match these filters."
        row={(a) => (
          <tr key={a.id}>
            <Td>{fmt(a.last_seen_at)}</Td>
            <Td><UserLink id={a.user_id} onUser={onUser} /></Td>
            <Td>
              <span className="font-medium">{a.title}</span>
              <span className="block text-xs text-slate-500">{a.summary}</span>
              {a.occurrence_count > 1 && <span className="text-xs text-slate-400">{a.occurrence_count} occurrences</span>}
            </Td>
            <Td><Badge tone={RISK_LEVEL_STYLE[a.severity]}>{label(a.severity)}</Badge></Td>
            <Td>{label(a.status)}{a.resolution ? ` (${label(a.resolution)})` : ''}</Td>
            {canAct && (
              <Td>
                <div className="flex flex-wrap gap-2 text-xs">
                  {a.status === 'open' && <ActionButton onClick={() => act(a, 'acknowledge')}>Acknowledge</ActionButton>}
                  {(a.status === 'open' || a.status === 'acknowledged') && <ActionButton onClick={() => act(a, 'resolve')}>Resolve</ActionButton>}
                  {(a.status === 'open' || a.status === 'acknowledged') && <ActionButton onClick={() => act(a, 'dismiss')}>Dismiss</ActionButton>}
                  {(a.status === 'resolved' || a.status === 'dismissed') && <ActionButton onClick={() => act(a, 'reopen')}>Reopen</ActionButton>}
                </div>
              </Td>
            )}
          </tr>
        )}
      />
    </div>
  );
}

// ---------------------------------------------------------------------------

function Timeline({ initialUser = '' }) {
  const { endpoints } = useEndpoints();
  const endpointName = useMemo(() => new Map(endpoints.map((e) => [e.id, e.display_name || e.hostname])), [endpoints]);
  const [f, setF] = useState({ ...EMPTY_TIMELINE_FILTERS, user_id: initialUser });
  const [applied, setApplied] = useState(f);
  const queries = useMemo(() => timelineQueries(applied), [applied]);
  const events = usePaged(fetchUebaEvents, queries.events);
  const sessions = usePaged(fetchUebaSessions, queries.sessions);
  const device = (id) => (id ? endpointName.get(id) || `${id.slice(0, 8)}…` : '—');

  return (
    <div className="space-y-4">
      <FilterBar onApply={() => setApplied({ ...f })}>
        <Field label="User"><TextInput value={f.user_id} onChange={(v) => setF((x) => ({ ...x, user_id: v }))} placeholder={'DOMAIN\\user'} /></Field>
        <Field label="Endpoint">
          <select value={f.device_id} onChange={(e) => setF((x) => ({ ...x, device_id: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
            <option value="">All endpoints</option>
            {endpoints.map((e) => <option key={e.id} value={e.id}>{e.display_name || e.hostname}</option>)}
          </select>
        </Field>
        <Field label="Activity">
          <select value={f.category} onChange={(e) => setF((x) => ({ ...x, category: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
            <option value="">All</option>
            {ACTIVITY_CATEGORIES.map((c) => <option key={c} value={c}>{CATEGORY_LABELS[c]}</option>)}
          </select>
        </Field>
        <DateRange f={f} setF={setF} />
      </FilterBar>

      <section>
        <h3 className="mb-1 text-sm font-medium text-slate-700">Windows sessions</h3>
        <p className="mb-2 text-xs text-slate-400">
          A start time is shown only when the logon itself was seen; an end time only when Windows reported the logoff.
          Neither is ever estimated.
        </p>
        <Table
          head={['First seen', 'User', 'Endpoint', 'Kind', 'Started', 'Ended', 'Duration', 'Locks', 'Idle', 'Apps in use', 'State']}
          state={sessions}
          what="sessions"
          empty="No sessions recorded (needs a monitor_user_activity policy)."
          row={(s) => (
            <tr key={`${s.endpoint_id}:${s.session_key}`}>
              <Td>{fmt(s.first_seen_at)}</Td>
              <Td><span className="font-mono text-xs">{s.user_name || <span className="text-slate-400">unresolved</span>}</span></Td>
              <Td>{device(s.endpoint_id)}</Td>
              <Td>{label(s.session_kind)}</Td>
              <Td>{s.started_at ? fmt(s.started_at) : <span className="text-slate-400" title="The logon was not seen">unknown</span>}</Td>
              <Td>{s.ended_at ? fmt(s.ended_at) : <span className="text-slate-400">{s.end_status === 'open' ? 'open' : 'unknown'}</span>}</Td>
              <Td>{formatDuration(s.duration_seconds)}</Td>
              <Td>{s.lock_count ?? 0}</Td>
              <Td>{formatDuration(s.idle_seconds)}</Td>
              <Td>{formatDuration(s.app_foreground_seconds)}</Td>
              <Td>{END_STATUS_LABELS[s.end_status] || label(s.end_status)}{s.end_reason ? ` · ${label(s.end_reason)}` : ''}</Td>
            </tr>
          )}
        />
      </section>

      <section>
        <h3 className="mb-2 text-sm font-medium text-slate-700">Behaviour events</h3>
        <Table
          head={['When', 'User', 'Attribution', 'Endpoint', 'Activity', 'Event', 'Application']}
          state={events}
          what="events"
          empty="No events in this window (default: the last 7 days)."
          row={(e) => {
            const confidence = identityConfidence(e);
            return (
              <tr key={e.event_id}>
                <Td>{fmt(e.occurred_at)}</Td>
                <Td><span className="font-mono text-xs">{e.user_id || '—'}</span></Td>
                <Td><span title={CONFIDENCE_HINT[confidence]}><Badge tone={CONFIDENCE_STYLE[confidence]}>{confidence}</Badge></span></Td>
                <Td>{device(e.device_id)}</Td>
                <Td>{CATEGORY_LABELS[e.activity_category] || label(e.activity_category)}</Td>
                <Td>{eventLabel(e.event_type)}{e.success === false ? <span className="ml-1 text-xs text-red-600">(failed / blocked)</span> : null}</Td>
                <Td><span className="font-mono text-xs">{e.application_name || '—'}</span></Td>
              </tr>
            );
          }}
        />
      </section>
    </div>
  );
}

// ---------------------------------------------------------------------------

function UserDetail({ userId, onClose }) {
  const [summary, setSummary] = useState(undefined);
  const [error, setError] = useState(null);
  const history = usePaged(useCallback((q) => fetchUebaRiskHistory(userId, q), [userId]), useMemo(() => ({ limit: 30 }), []));
  useEffect(() => {
    let alive = true;
    setSummary(undefined);
    setError(null);
    fetchUebaUserSummary(userId)
      .then((s) => alive && setSummary(s))
      .catch((e) => alive && (e.message === 'not found' ? setSummary(null) : setError(e.message)));
    return () => { alive = false; };
  }, [userId]);
  const snapshot = summary?.risk?.snapshot;
  const components = Array.isArray(snapshot?.components) ? snapshot.components : [];

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/30" role="dialog" aria-modal="true" aria-label={`UEBA detail for ${userId}`} onClick={onClose}>
      <div className="h-full w-full max-w-3xl overflow-y-auto bg-white p-5 shadow-xl" onClick={(e) => e.stopPropagation()}>
        <div className="mb-3 flex items-start justify-between">
          <div>
            <h3 className="text-base font-semibold text-slate-900">{userId}</h3>
            <p className="text-xs text-slate-400">Behaviour risk and evidence for this user.</p>
          </div>
          <button type="button" onClick={onClose} className="text-sm text-slate-500 hover:text-slate-900">Close</button>
        </div>
        {error && <p className="text-sm text-red-600">Failed to load: {error}</p>}
        {summary === undefined && !error && <p className="text-sm text-slate-400">Loading…</p>}
        {summary === null && <p className="text-sm text-slate-500">No UEBA data for this user yet.</p>}
        {summary && (
          <div className="space-y-4 text-sm">
            <div className="flex flex-wrap gap-3">
              <Tile title="Risk score" value={summary.risk?.state?.status === 'insufficient_data' ? '—' : (summary.risk?.state?.score ?? '—')}
                hint={summary.risk?.state?.status === 'insufficient_data' ? 'Not enough history to score' : undefined} />
              <Tile title="Level" value={label(summary.risk?.state?.risk_level) || '—'} tone={RISK_LEVEL_STYLE[summary.risk?.state?.risk_level]} />
              <Tile title="Open alerts" value={summary.open_alerts.length} />
              <Tile title="Active anomaly episodes" value={summary.active_episodes.length} />
            </div>

            {snapshot && (
              <section>
                <h4 className="mb-1 font-medium text-slate-700">Why this score</h4>
                <p className="text-xs text-slate-500">
                  {snapshot.flagged_count} flagged of {snapshot.classified_count} measured activity-days ({snapshot.anomalous_count} anomalous,
                  {' '}{snapshot.suspicious_count} suspicious) across {snapshot.family_count} activity type(s);
                  {' '}{snapshot.persistent_episode_count} persistent episode(s). Scored {fmt(snapshot.as_of)}.
                </p>
                {components.length > 0 && (
                  <ul className="mt-1 list-disc pl-5 text-xs text-slate-600">
                    {components.slice(0, 10).map((c, i) => (
                      <li key={i}>{label(c.activity_type || c.family || c.kind)}{c.points !== undefined ? `: ${c.points} points` : ''}{c.reason ? ` — ${c.reason}` : ''}</li>
                    ))}
                  </ul>
                )}
              </section>
            )}

            <section>
              <h4 className="mb-1 font-medium text-slate-700">Score history</h4>
              {history.error ? <p className="text-xs text-red-600">{history.error}</p> : history.rows.length === 0
                ? <p className="text-xs text-slate-400">{history.loading ? 'Loading…' : 'No history in the last 30 days.'}</p>
                : (
                  <div className="flex h-16 items-end gap-0.5" role="img" aria-label="Risk score history">
                    {history.rows.slice().reverse().map((h) => (
                      <div key={h.id} className={`flex-1 ${RISK_LEVEL_STYLE[h.risk_level]?.split(' ')[0] || 'bg-slate-200'}`}
                        style={{ height: `${Math.max(2, (h.score || 0) * 0.6)}px` }} title={`${fmt(h.as_of)}: ${h.score} (${h.risk_level})`} />
                    ))}
                  </div>
                )}
            </section>

            <section>
              <h4 className="mb-1 font-medium text-slate-700">Open alerts</h4>
              {summary.open_alerts.length === 0 ? <p className="text-xs text-slate-400">None.</p> : (
                <ul className="space-y-1">
                  {summary.open_alerts.map((a) => (
                    <li key={a.id}><Badge tone={RISK_LEVEL_STYLE[a.severity]}>{label(a.severity)}</Badge> {a.title} <span className="text-xs text-slate-400">({fmt(a.last_seen_at)})</span></li>
                  ))}
                </ul>
              )}
            </section>

            <section>
              <h4 className="mb-1 font-medium text-slate-700">Anomaly episodes</h4>
              {summary.active_episodes.length === 0 ? <p className="text-xs text-slate-400">None active.</p> : (
                <ul className="space-y-1 text-xs">
                  {summary.active_episodes.map((e) => (
                    <li key={e.id}>{label(e.activity_type)}: {label(e.status?.toLowerCase())}, {e.qualifying_anomaly_count} anomalous period(s) since {fmt(e.first_detected_at)}</li>
                  ))}
                </ul>
              )}
            </section>

            <section>
              <h4 className="mb-1 font-medium text-slate-700">Recent escalations</h4>
              {summary.recent_escalations.length === 0 ? <p className="text-xs text-slate-400">None recorded.</p> : (
                <ul className="space-y-1 text-xs">
                  {summary.recent_escalations.map((e) => (
                    <li key={e.id}>
                      {fmt(e.created_at)}: {label(e.from_level) || '—'} → {label(e.to_level) || '—'}
                      {e.delta !== null && e.delta !== undefined ? ` (${e.delta > 0 ? '+' : ''}${e.delta})` : ''} · {label(e.trigger_type)}
                      {e.summary ? <span className="text-slate-500"> — {e.summary}</span> : null}
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section>
              <h4 className="mb-1 font-medium text-slate-700">Baseline</h4>
              {!summary.baseline ? <p className="text-xs text-slate-400">No baseline yet.</p> : (
                <div className="text-xs text-slate-600">
                  <p>{label(summary.baseline.status)}{summary.baseline.status_reason ? ` — ${label(summary.baseline.status_reason)}` : ''} (calculated {fmt(summary.baseline.calculated_at)})</p>
                  <ul className="mt-1 list-disc pl-5">
                    {summary.baseline.modules.map((m) => (
                      <li key={`${m.module}:${m.activity_type}`}>{label(m.module)} / {label(m.activity_type)}: {label(m.status)}{m.telemetry_status ? `, telemetry ${label(m.telemetry_status)}` : ''}</li>
                    ))}
                  </ul>
                </div>
              )}
            </section>

            <section>
              <h4 className="mb-2 font-medium text-slate-700">Activity</h4>
              <Timeline initialUser={userId} />
            </section>
          </div>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// small pieces

function Table({ head, state, row, empty, what }) {
  return (
    <div>
      {state.error && <ErrorLine what={what} error={state.error} onRetry={state.retry} />}
      <div className="overflow-x-auto rounded-lg border border-slate-200">
        <table className="min-w-full divide-y divide-slate-200 text-sm">
          <thead className="bg-slate-50"><tr>{head.map((h) => <th key={h} className="px-3 py-2 text-left text-xs font-medium uppercase tracking-wide text-slate-500">{h}</th>)}</tr></thead>
          <tbody className="divide-y divide-slate-100 bg-white">
            {!state.loading && !state.error && state.rows.length === 0 && (
              <tr><td colSpan={head.length} className="px-4 py-6 text-center text-slate-400">{empty}</td></tr>
            )}
            {state.rows.map(row)}
            {state.loading && <tr><td colSpan={head.length} className="px-4 py-3 text-center text-slate-400">Loading…</td></tr>}
          </tbody>
        </table>
      </div>
      {state.next && !state.loading && (
        <button type="button" onClick={state.more} className="mt-2 text-sm font-medium text-slate-700 underline">Load more</button>
      )}
    </div>
  );
}

function ErrorLine({ what, error, onRetry }) {
  const denied = /403|forbidden|insufficient|role/i.test(error);
  return (
    <p className="mb-2 text-sm text-red-600">
      {denied ? `Your role cannot view ${what}.` : `Failed to load ${what}: ${error}`}{' '}
      {!denied && onRetry && <button type="button" className="font-medium underline" onClick={onRetry}>Retry</button>}
    </p>
  );
}

function FilterBar({ children, onApply }) {
  return (
    <form onSubmit={(e) => { e.preventDefault(); onApply(); }} className="flex flex-wrap items-end gap-3 rounded-lg border border-slate-200 bg-white p-3">
      {children}
      <button type="submit" className="rounded-md bg-slate-900 px-3 py-2 text-sm font-medium text-white hover:bg-slate-800">Apply</button>
    </form>
  );
}

function DateRange({ f, setF }) {
  return (
    <>
      <Field label="From"><input type="date" value={f.from} onChange={(e) => setF((x) => ({ ...x, from: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" /></Field>
      <Field label="To"><input type="date" value={f.to} onChange={(e) => setF((x) => ({ ...x, to: e.target.value }))} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm" /></Field>
    </>
  );
}

function Field({ label: text, children }) {
  return (
    <label className="flex flex-col gap-1 text-xs font-medium text-slate-600">
      {text}
      {children}
    </label>
  );
}

function TextInput({ value, onChange, placeholder }) {
  return <input value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} className="w-40 rounded-md border border-slate-300 px-2 py-1.5 text-sm" />;
}

function Select({ value, onChange, options }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)} className="rounded-md border border-slate-300 px-2 py-1.5 text-sm">
      <option value="">All</option>
      {options.map((o) => <option key={o} value={o}>{label(o.toLowerCase())}</option>)}
    </select>
  );
}

function Badge({ tone, children }) {
  return <span className={`inline-block rounded px-1.5 py-0.5 text-xs ${tone || 'bg-slate-100 text-slate-700'}`}>{children}</span>;
}

function ActionButton({ onClick, children }) {
  return <button type="button" onClick={onClick} className="rounded border border-slate-300 px-2 py-0.5 hover:bg-slate-50">{children}</button>;
}

function UserLink({ id, onUser }) {
  if (!id) return <span className="text-slate-400">—</span>;
  return <button type="button" className="font-mono text-xs text-slate-800 underline" onClick={() => onUser(id)}>{id}</button>;
}

function Td({ children }) {
  return <td className="px-3 py-2 align-top">{children}</td>;
}
