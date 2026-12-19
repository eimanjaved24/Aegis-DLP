# Risk engine: performance measurements
**Synthetic and indicative only.** Measured with `manager/server/scripts/risk-benchmark.js`
(`node scripts\risk-benchmark.js 5000`) on the developer's Windows machine (Node 24.18.0),
using the in-process PostgreSQL from the test helpers. This is not Supabase and not a network
database, so production latencies will differ, mostly upward. Rerun the script to compare.

| Measurement (5000 synthetic USB events, 20 devices) | Result |
|---|---|
| Score 50,000 events in memory | about 2.6 s (roughly 19,000 events per second) |
| Store 5000 scores, batches of 500 | about 9.8 s (the test client inserts row by row; a real batch upsert should be faster) |
| Redeliver the same 5000 events | about 8.4 s; the table stays at 5000 rows (no duplicates) |
| Device ranking over 5000 rows | about 0.34 s |
| One device's risk | about 18 ms |
| Evaluate escalations for 20 devices | about 0.61 s; 20 opened |

A first run in a Linux sandbox was about 2.5 to 3 times faster (scoring 50,000 events in
0.94 s); the figures above are the ones to quote.

## What was and was not measured
Measured: calculation cost, duplicate handling at volume, and query and aggregation time on a
bounded set. Not measured: latency in production, queue growth (there is no queue; scoring runs
inside ingest), database growth in real use, and behaviour with the UEBA jobs running. Scoring
failures are logged (`[event-risk]`) and do not reject the agent's events; they are not counted
anywhere yet.

## Design limits that bound the cost
Reads are capped at 1000 rows per user, device or session and 5000 for rankings, and the
response says `truncated` when the cap is hit. Settings are cached for 30 seconds. Each
calculation reads a window of at most 90 days, never a user's whole history. Old scores can be
deleted with `RISK_SCORE_RETENTION_DAYS`.
