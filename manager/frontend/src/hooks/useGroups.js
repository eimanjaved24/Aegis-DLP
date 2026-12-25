import { useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';
import { cacheGeneration, recall, remember } from '../lib/cache';

// Same fetch + realtime-subscribe shape as useEndpoints, for
// endpoint_groups (public-safe, anon-readable -- see migration 0004).
export function useGroups() {
  const [groups, setGroups] = useState(() => recall('hook:groups') ?? []);
  const [loading, setLoading] = useState(() => recall('hook:groups') === undefined);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;

    async function loadInitial() {
      const since = cacheGeneration();
      const { data, error: fetchError } = await supabase
        .from('endpoint_groups')
        .select('*')
        .order('name', { ascending: true });

      if (cancelled) return;
      if (fetchError) {
        setError(fetchError.message);
      } else {
        setGroups(data || []);
        remember('hook:groups', data || [], since);
      }
      setLoading(false);
    }

    loadInitial();

    const channel = supabase
      .channel(`endpoint-groups-changes-${crypto.randomUUID()}`)
      .on(
        'postgres_changes',
        { event: '*', schema: 'public', table: 'endpoint_groups' },
        (payload) => {
          setGroups((current) => {
            if (payload.eventType === 'INSERT') {
              const exists = current.some((g) => g.id === payload.new.id);
              return exists ? current : [...current, payload.new];
            }
            if (payload.eventType === 'UPDATE') {
              return current.map((g) => (g.id === payload.new.id ? payload.new : g));
            }
            if (payload.eventType === 'DELETE') {
              return current.filter((g) => g.id !== payload.old.id);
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

  return { groups, loading, error };
}
