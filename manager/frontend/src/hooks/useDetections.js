import { useEffect, useState } from 'react';
import { supabase } from '../supabaseClient';

// Same fetch + realtime-subscribe shape as useEndpoints/usePolicies, for
// `detections` (authenticated-read RLS -- see migration 0007). Ordered
// by last_seen_at (not detected_at) since 0016_detection_deduplication.sql:
// an alert that's still actively recurring right now is more urgent than
// one that fired once three days ago and hasn't repeated since, even if
// the one-off technically has a more recent detected_at from a different
// endpoint. detected_at is kept as-is on each row for "first seen".
export function useDetections() {
  const [detections, setDetections] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;

    async function loadInitial() {
      const { data, error: fetchError } = await supabase
        .from('detections')
        .select('*')
        .order('last_seen_at', { ascending: false })
        .limit(200);

      if (cancelled) return;
      if (fetchError) {
        setError(fetchError.message);
      } else {
        setDetections(data || []);
      }
      setLoading(false);
    }

    loadInitial();

    const channel = supabase
      .channel('detections-changes')
      .on(
        'postgres_changes',
        { event: '*', schema: 'public', table: 'detections' },
        (payload) => {
          setDetections((current) => {
            if (payload.eventType === 'INSERT') {
              const exists = current.some((d) => d.id === payload.new.id);
              // New detections go to the front -- this table is
              // newest-first by last_seen_at, unlike policies/endpoints
              // which sort by name.
              return exists ? current : [payload.new, ...current];
            }
            if (payload.eventType === 'UPDATE') {
              // Two different things produce an UPDATE here: an
              // analyst changing status (acknowledge/resolve/false
              // positive) via PATCH, and a dedup merge bumping
              // occurrence_count/last_seen_at when the same value
              // re-appears (see 0016_detection_deduplication.sql). A
              // status edit shouldn't reshuffle the list mid-triage --
              // that's just confusing -- but a dedup bump genuinely is
              // "this alert just became active again" and belongs back
              // at the top, matching the last_seen_at sort order above.
              const previous = current.find((d) => d.id === payload.new.id);
              const isDedupBump = previous && payload.new.last_seen_at !== previous.last_seen_at;
              const withoutOld = current.filter((d) => d.id !== payload.new.id);
              return isDedupBump
                ? [payload.new, ...withoutOld]
                : current.map((d) => (d.id === payload.new.id ? payload.new : d));
            }
            if (payload.eventType === 'DELETE') {
              return current.filter((d) => d.id !== payload.old.id);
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

  return { detections, loading, error };
}
