import { useEffect, useMemo, useState } from 'react';
import { supabase } from '../supabaseClient';
import { formatRelativeTime } from '../lib/time';

export default function EndpointsTable() {
  const [endpoints, setEndpoints] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  // Bumped every few seconds purely to force "X sec ago" labels to
  // re-render even when no realtime event has come in.
  const [, setClockTick] = useState(0);

  useEffect(() => {
    let cancelled = false;

    async function loadInitial() {
      const { data, error: fetchError } = await supabase
        .from('endpoints')
        .select('*')
        .order('hostname', { ascending: true });

      if (cancelled) return;
      if (fetchError) {
        setError(fetchError.message);
      } else {
        setEndpoints(data || []);
      }
      setLoading(false);
    }

    loadInitial();

    const channel = supabase
      .channel('endpoints-changes')
      .on(
        'postgres_changes',
        { event: '*', schema: 'public', table: 'endpoints' },
        (payload) => {
          setEndpoints((current) => {
            if (payload.eventType === 'INSERT') {
              const exists = current.some((e) => e.id === payload.new.id);
              return exists ? current : [...current, payload.new];
            }
            if (payload.eventType === 'UPDATE') {
              return current.map((e) => (e.id === payload.new.id ? payload.new : e));
            }
            if (payload.eventType === 'DELETE') {
              return current.filter((e) => e.id !== payload.old.id);
            }
            return current;
          });
        }
      )
      .subscribe();

    return () => {
      cancelled = true;
      supabase.removeChannel(channel);
    };
  }, []);

  useEffect(() => {
    const interval = setInterval(() => setClockTick((t) => t + 1), 5000);
    return () => clearInterval(interval);
  }, []);

  const sorted = useMemo(
    () => [...endpoints].sort((a, b) => a.hostname.localeCompare(b.hostname)),
    [endpoints]
  );

  if (loading) {
    return <p className="p-6 text-slate-500">Loading endpoints...</p>;
  }

  if (error) {
    return <p className="p-6 text-red-600">Failed to load endpoints: {error}</p>;
  }

  return (
    <div className="overflow-x-auto rounded-lg border border-slate-200">
      <table className="min-w-full divide-y divide-slate-200 text-sm">
        <thead className="bg-slate-50">
          <tr>
            <Th>Hostname</Th>
            <Th>Status</Th>
            <Th>OS Version</Th>
            <Th>Agent Version</Th>
            <Th>Last Seen</Th>
            <Th>IP Address</Th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100 bg-white">
          {sorted.length === 0 && (
            <tr>
              <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                No endpoints registered yet.
              </td>
            </tr>
          )}
          {sorted.map((endpoint) => (
            <tr key={endpoint.id} className="hover:bg-slate-50">
              <td className="whitespace-nowrap px-4 py-3 font-medium text-slate-900">
                {endpoint.hostname}
              </td>
              <td className="whitespace-nowrap px-4 py-3">
                <StatusBadge status={endpoint.status} />
              </td>
              <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                {endpoint.os_version || '—'}
              </td>
              <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                {endpoint.agent_version || '—'}
              </td>
              <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                {formatRelativeTime(endpoint.last_seen_at)}
              </td>
              <td className="whitespace-nowrap px-4 py-3 text-slate-600">
                {endpoint.ip_address || '—'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Th({ children }) {
  return (
    <th className="px-4 py-3 text-left text-xs font-semibold uppercase tracking-wide text-slate-500">
      {children}
    </th>
  );
}

function StatusBadge({ status }) {
  const online = status === 'online';
  return (
    <span className="inline-flex items-center gap-2">
      <span
        className={`h-2.5 w-2.5 rounded-full ${online ? 'bg-green-500' : 'bg-red-500'}`}
        aria-hidden="true"
      />
      <span className={online ? 'text-green-700' : 'text-red-700'}>
        {online ? 'Online' : 'Offline'}
      </span>
    </span>
  );
}
