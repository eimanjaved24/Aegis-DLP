# Risk engine: performance measurements
**Synthetic and indicative only.** Measured with `manager/server/scripts/risk-benchmark.js`
(`node scripts/risk-benchmark.js 5000`) on a Linux sandbox, Node 22, using the in-process
PostgreSQL from the test helpers. This is not Supabase, not a network database and not a
Windows machine, so real latencies will differ, mostly upward. Rerun the script on your
machine and replace these numbers with yours.

| Measurement (5000 synthetic USB events, 20 devices) | Result |
|---|---|
| Score 50,000 events in memory | about 0.94 s (roughly 53,000 events per second) |
| Store 5000 scores, batches of 500 | about 3.0 s (the test client inserts row by row; a real batch upsert should be faster) |
| Redeliver the same 5000 events | about 1.9 s; the table stays at 5000 rows (no duplicates) |
| Device ranking over 5000 rows | about 0.11 s |
| One device's risk | about 5 ms |
| Evaluate escalations for 20 devices | about 0.18 s; 20 opened |

## What was and was not measured
Measured above: calculation cost, duplicate handling at volume, query and aggregation time on
a bounded set. Not measured: calculation latency in production, queue growth (there is no
queue; scoring runs inside ingest), database growth in real use, and behaviour with the real
UEBA jobs running. Scoring failures are logged (`[event-risk]`) and do not reject the agent's
events; they are not counted anywhere yet.

## Design limits that bound the cost
Reads are capped at 1000 rows per user, device or session and 5000 for rankings, and the
response says `truncated` when the cap is hit. Settings are cached for 30 seconds. Scores are
not recalculated for a user's whole history: each calculation reads a window of at most 90
days. Old scores can be deleted with `RISK_SCORE_RETENTION_DAYS`.
