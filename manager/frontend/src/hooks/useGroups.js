import { useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';

// Same fetch + realtime-subscribe shape as useEndpoints, for
// endpoint_groups (public-safe, anon-readable -- see migration 0004).
export function useGroups() {
  const [groups, setGroups] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;

    async function loadInitial() {
      const { data, error: fetchError } = await supabase
        .from('endpoint_groups')
        .select('*')
        .order('name', { ascending: true });

      if (cancelled) return;
      if (fetchError) {
        setError(fetchError.message);
      } else {
        setGroups(data || []);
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
