// One timestamp policy for every source: events are stored as UTC instants.

const { QUALITY_FLAGS, MAX_FUTURE_SKEW_MS, MIN_PLAUSIBLE_TIME_MS } = require('./constants');

function parseInstant(value) {
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  if (typeof value === 'string' && value.trim() === '') return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

// Picks the event time.
//   occurred_at is the source's own clock (the agent's, per migration 0007).
//   ingestTs is when the manager received the row -- the fallback.
// Returns { occurredAt: ISO string | null, flags, originalOccurredAt? }.
// occurredAt is null only when neither clock is usable; the caller rejects
// (and counts) that row rather than inventing a time for it.
function resolveOccurredAt(occurred, ingestTs, now = new Date()) {
  const own = parseInstant(occurred);
  const ingest = parseInstant(ingestTs);
  const usableIngest = ingest && ingest.getTime() >= MIN_PLAUSIBLE_TIME_MS && ingest.getTime() <= now.getTime() + MAX_FUTURE_SKEW_MS
    ? ingest : null;

  if (!own) {
    return usableIngest
      ? { occurredAt: usableIngest.toISOString(), flags: [QUALITY_FLAGS.TIMESTAMP_MISSING] }
      : { occurredAt: null, flags: [QUALITY_FLAGS.TIMESTAMP_MISSING] };
  }
  if (own.getTime() < MIN_PLAUSIBLE_TIME_MS) {
    return usableIngest
      ? {
        occurredAt: usableIngest.toISOString(),
        flags: [QUALITY_FLAGS.TIMESTAMP_IMPLAUSIBLE],
        originalOccurredAt: own.toISOString(),
      }
      : { occurredAt: null, flags: [QUALITY_FLAGS.TIMESTAMP_IMPLAUSIBLE] };
  }
  if (own.getTime() > now.getTime() + MAX_FUTURE_SKEW_MS) {
    return usableIngest
      ? {
        occurredAt: usableIngest.toISOString(),
        flags: [QUALITY_FLAGS.TIMESTAMP_FUTURE],
        originalOccurredAt: own.toISOString(),
      }
      : { occurredAt: null, flags: [QUALITY_FLAGS.TIMESTAMP_FUTURE] };
  }
  return { occurredAt: own.toISOString(), flags: [] };
}

module.exports = { parseInstant, resolveOccurredAt };
