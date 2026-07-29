import { useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';

// Same fetch + realtime-subscribe shape as useEndpoints/useGroups, for
// `policies` (authenticated-read RLS -- see migration 0006).
export function usePolicies() {
  const [policies, setPolicies] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;

    async function loadInitial() {
      const { data, error: fetchError } = await supabase
        .from('policies')
        .select('*')
        .order('name', { ascending: true });

      if (cancelled) return;
      if (fetchError) {
        setError(fetchError.message);
      } else {
        setPolicies(data || []);
      }
      setLoading(false);
    }

    loadInitial();

    const channel = supabase
      .channel(`policies-changes-${crypto.randomUUID()}`)
      .on(
        'postgres_changes',
        { event: '*', schema: 'public', table: 'policies' },
        (payload) => {
          setPolicies((current) => {
            if (payload.eventType === 'INSERT') {
              const exists = current.some((p) => p.id === payload.new.id);
              return exists ? current : [...current, payload.new];
            }
            if (payload.eventType === 'UPDATE') {
              return current.map((p) => (p.id === payload.new.id ? payload.new : p));
            }
            if (payload.eventType === 'DELETE') {
              return current.filter((p) => p.id !== payload.old.id);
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

  return { policies, loading, error };
}
