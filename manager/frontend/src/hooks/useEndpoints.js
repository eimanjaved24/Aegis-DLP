import { useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';
import { cacheGeneration, recall, remember } from '../lib/cache';

// Shared read model for `endpoints`: initial fetch + a realtime
// subscription that keeps it in sync. Used by both the Dashboard (for
// aggregate counts) and the endpoint table (for the row list), so the
// fetch/subscribe logic lives in one place.
export function useEndpoints() {
  const [endpoints, setEndpoints] = useState(() => recall('hook:endpoints') ?? []);
  const [loading, setLoading] = useState(() => recall('hook:endpoints') === undefined);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;

    async function loadInitial() {
      const since = cacheGeneration();
      const { data, error: fetchError } = await supabase
        .from('endpoints')
        .select('*')
        .order('hostname', { ascending: true });

      if (cancelled) return;
      if (fetchError) {
        setError(fetchError.message);
      } else {
        setEndpoints(data || []);
        remember('hook:endpoints', data || [], since);
      }
      setLoading(false);
    }

    loadInitial();

    const channel = supabase
      .channel(`endpoints-changes-${crypto.randomUUID()}`)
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

  return { endpoints, loading, error };
}
