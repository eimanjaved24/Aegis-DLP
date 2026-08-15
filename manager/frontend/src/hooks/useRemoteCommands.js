import { useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';

// Tracks only the most recent remote_commands row per endpoint, kept
// live via realtime -- v1 UI need is "what's the last command I sent
// and how did it go", not a full history view (see migration 0013's
// notes on why remote_commands itself has no such restriction; this is
// purely a client-side reduction for display).
export function useRemoteCommands() {
  const [latestByEndpoint, setLatestByEndpoint] = useState({});

  useEffect(() => {
    let cancelled = false;

    function upsertIfNewer(current, row) {
      const existing = current[row.endpoint_id];
      if (existing && new Date(existing.requested_at) > new Date(row.requested_at)) {
        return current;
      }
      return { ...current, [row.endpoint_id]: row };
    }

    async function loadInitial() {
      const { data, error } = await supabase
        .from('remote_commands')
        .select('id, endpoint_id, command_type, status, result, requested_at')
        .order('requested_at', { ascending: false })
        .limit(500);

      if (cancelled) return;
      if (!error && data) {
        const map = {};
        // Newest-first, so the first row seen per endpoint_id is already
        // the latest -- don't let a later (older) row overwrite it.
        for (const row of data) {
          if (!map[row.endpoint_id]) map[row.endpoint_id] = row;
        }
        setLatestByEndpoint(map);
      }
    }

    loadInitial();

    const channel = supabase
      .channel('remote-commands-changes')
      .on(
        'postgres_changes',
        { event: '*', schema: 'public', table: 'remote_commands' },
        (payload) => {
          // remote_commands rows are never deleted in normal use.
          if (payload.eventType === 'DELETE') return;
          setLatestByEndpoint((current) => upsertIfNewer(current, payload.new));
        }
      )
      .subscribe();

    return () => {
      cancelled = true;
      supabase.removeChannel(channel);
    };
  }, []);

  return latestByEndpoint;
}