import { useCallback, useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';
import { fetchAlerts, acknowledgeAlert } from '../lib/api';

const MAX_ALERTS = 50;

// Shared read model for the alerts feed: initial fetch through the API
// (read_only+; the fetch is the backstop that also brings in the embedded
// incident summary), then a realtime subscription -- alerts is in the
// supabase_realtime publication (migration 0013) and RLS lets any
// authenticated role read it, so inserts made by the conversion triggers
// and the Express sweeper/policy routes show up live. New alerts are
// prepended (newest-first, matching the API's sort) and the list is
// capped at MAX_ALERTS.
//
// Used by both the header Alert Center bell and the Dashboard's "Recent
// alerts" panel, so fetch/subscribe/acknowledge live in one place -- same
// shared-read-model idea as useEndpoints/usePolicies. (Like useEndpoints,
// each caller gets its own channel; that's the established pattern.)
export function useAlerts() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;

    fetchAlerts(MAX_ALERTS)
      .then((data) => {
        if (!cancelled) setAlerts(data || []);
      })
      .catch((err) => {
        if (!cancelled) setError(err.message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    const channel = supabase
      .channel(`alerts-changes-${crypto.randomUUID()}`)
      .on(
        'postgres_changes',
        { event: 'INSERT', schema: 'public', table: 'alerts' },
        (payload) => {
          setAlerts((current) => {
            if (current.some((a) => a.id === payload.new.id)) return current;
            return [payload.new, ...current].slice(0, MAX_ALERTS);
          });
        }
      )
      .subscribe();

    return () => {
      cancelled = true;
      supabase.removeChannel(channel);
    };
  }, []);

  // Marks an alert acknowledged via the API (admin+) and swaps the
  // returned row in locally so the feed reflects it without a refetch.
  const acknowledge = useCallback(async (id) => {
    const updated = await acknowledgeAlert(id);
    setAlerts((current) => current.map((a) => (a.id === id ? updated : a)));
    return updated;
  }, []);

  return { alerts, loading, error, acknowledge };
}
