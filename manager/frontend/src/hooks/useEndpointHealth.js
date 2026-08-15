import { useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';

// Live per-endpoint health snapshot (cpu/ram/disk/uptime) -- same
// fetch-then-subscribe pattern as useEndpoints/useGroups. One row per
// endpoint (endpoint_health.endpoint_id is the primary key), so no
// reduction logic is needed the way useRemoteCommands needs one.
export function useEndpointHealth() {
  const [healthById, setHealthById] = useState({});

  useEffect(() => {
    let cancelled = false;

    async function loadInitial() {
      const { data, error } = await supabase.from('endpoint_health').select('*');
      if (cancelled) return;
      if (!error && data) {
        const map = {};
        for (const row of data) map[row.endpoint_id] = row;
        setHealthById(map);
      }
    }

    loadInitial();

    const channel = supabase
      .channel('endpoint-health-changes')
      .on(
        'postgres_changes',
        { event: '*', schema: 'public', table: 'endpoint_health' },
        (payload) => {
          if (payload.eventType === 'DELETE') {
            setHealthById((current) => {
              const next = { ...current };
              delete next[payload.old.endpoint_id];
              return next;
            });
            return;
          }
          setHealthById((current) => ({
            ...current,
            [payload.new.endpoint_id]: payload.new,
          }));
        }
      )
      .subscribe();

    return () => {
      cancelled = true;
      supabase.removeChannel(channel);
    };
  }, []);

  return healthById;
}