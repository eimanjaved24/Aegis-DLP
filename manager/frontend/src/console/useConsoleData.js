import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { supabase } from '../supabaseClient';
import { cacheGeneration, recall, remember } from '../lib/cache';

// Aggregates for the console charts, read straight from Supabase. Incidents
// and alerts have authenticated-read RLS for every role (migration 0013, the
// same route the old Dashboard used), so this works without the admin-only
// /api/incidents route. Nothing here is estimated: an empty database gives
// empty charts, not placeholder numbers.
//
// The incidents table has no severity column, so severity is shown from
// ALERTS (info / warning / critical), which do carry it.
//
// The newest MAX_INCIDENTS incidents are loaded once; the time range is applied
// in the browser, so switching range is instant and needs no new query.

export const RANGES = ['auto', 7, 14, 30, 90, 'all'];
const MAX_INCIDENTS = 1000;
const ALERT_DAYS = 30;
const DAY = 864e5;

const startOfDay = (d) => {
  const x = new Date(d);
  x.setHours(0, 0, 0, 0);
  return x;
};
const startOfDaysAgo = (n) => {
  const d = startOfDay(new Date());
  d.setDate(d.getDate() - n);
  return d;
};

export function useConsoleData(range = 'auto') {
  const [raw, setRaw] = useState(() => recall('console-data') ?? null);
  const [error, setError] = useState(null);
  const alive = useRef(true);

  const load = useCallback(async () => {
    const since = cacheGeneration();
    const alertSince = startOfDaysAgo(ALERT_DAYS - 1).toISOString();
    const count = (status) =>
      supabase.from('incidents').select('id', { count: 'exact', head: true }).eq('status', status);

    const [all, recent, alerts, open, investigating] = await Promise.all([
      supabase.from('incidents').select('source,action_taken,created_at').order('created_at', { ascending: false }).limit(MAX_INCIDENTS),
      supabase.from('incidents').select('id,source,summary,action_taken,status,created_at,endpoints(hostname)').order('created_at', { ascending: false }).limit(7),
      supabase.from('alerts').select('severity,acknowledged_at').gte('created_at', alertSince).limit(5000),
      count('open'),
      count('investigating'),
    ]);

    if (!alive.current) return;
    const firstError = [all, recent, alerts, open, investigating].find((r) => r.error)?.error?.message ?? null;
    setError(firstError);
    const next = {
      incidents: all.data || [],
      recent: recent.data || [],
      alerts: alerts.data || [],
      open: open.count ?? 0,
      investigating: investigating.count ?? 0,
    };
    setRaw(next);
    if (!firstError) remember('console-data', next, since);
  }, []);

  useEffect(() => {
    alive.current = true;
    load();
    // Refresh on new/changed incidents when the table is in the realtime
    // publication (a no-op if it is not), plus a slow poll as the backstop.
    let timer;
    const soon = () => {
      clearTimeout(timer);
      timer = setTimeout(load, 800);
    };
    const channel = supabase
      .channel(`console-data-${crypto.randomUUID()}`)
      .on('postgres_changes', { event: '*', schema: 'public', table: 'incidents' }, soon)
      .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'alerts' }, soon)
      .subscribe();
    const poll = setInterval(load, 60000);
    return () => {
      alive.current = false;
      clearTimeout(timer);
      clearInterval(poll);
      supabase.removeChannel(channel);
    };
  }, [load]);

  const data = useMemo(() => {
    if (!raw) return null;

    const rows = raw.incidents.map((i) => ({ ...i, at: new Date(i.created_at) }));
    const today = startOfDay(new Date());

    // "Auto" = the smallest window that actually contains incidents, so a quiet
    // fortnight does not leave the charts blank when older data exists.
    let days = range;
    let expanded = false;
    if (range === 'auto') {
      days = [14, 30, 90].find((n) => rows.some((r) => r.at >= startOfDaysAgo(n - 1))) ?? (rows.length ? 'all' : 14);
      expanded = rows.length > 0 && days !== 14;
    }

    const oldest = rows.reduce((m, r) => (r.at < m ? r.at : m), new Date());
    const start = days === 'all' ? startOfDay(oldest) : startOfDaysAgo(days - 1);
    const span = Math.max(1, Math.round((today - start) / DAY) + 1);
    const step = span > 45 ? 7 : 1; // long ranges are grouped by week
    const n = Math.ceil(span / step);

    const detected = Array(n).fill(0);
    const blocked = Array(n).fill(0);
    const bySource = {};
    const matrix = Array.from({ length: 7 }, () => Array(24).fill(0));
    let total = 0;
    let blockedTotal = 0;

    for (const r of rows) {
      if (r.at < start) continue;
      const i = Math.floor(Math.round((startOfDay(r.at) - start) / DAY) / step);
      if (i < 0 || i >= n) continue;
      detected[i] += 1;
      total += 1;
      if (r.action_taken === 'blocked') {
        blocked[i] += 1;
        blockedTotal += 1;
      }
      bySource[r.source] = (bySource[r.source] || 0) + 1;
      matrix[(r.at.getDay() + 6) % 7][r.at.getHours()] += 1; // Monday = 0
    }

    const labels = Array.from({ length: n }, (_, i) => {
      const d = new Date(start);
      d.setDate(d.getDate() + i * step);
      return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
    });

    const severity = { critical: 0, warning: 0, info: 0 };
    let unacknowledged = 0;
    for (const a of raw.alerts) {
      if (a.severity in severity) severity[a.severity] += 1;
      if (!a.acknowledged_at) unacknowledged += 1;
    }

    return {
      labels,
      detected,
      blocked,
      total,
      blockedTotal,
      days,
      expanded,
      unit: step === 7 ? 'week' : 'day',
      rangeLabel: days === 'all' ? 'all time' : `last ${days} days`,
      truncated: raw.incidents.length >= MAX_INCIDENTS,
      bySource: Object.entries(bySource).sort((a, b) => b[1] - a[1]),
      matrix,
      severity,
      unacknowledged,
      open: raw.open,
      investigating: raw.investigating,
      recent: raw.recent,
    };
  }, [raw, range]);

  return { data, error, loading: raw === null && !error, reload: load };
}
