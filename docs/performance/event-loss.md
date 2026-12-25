# Audit capture and event loss (proposal section 6.3, target 6)

Target: audit log event capture rate of 100%, with less than 1% event loss.

## Audit log of policy changes

Measured 2026-12-23 on the live manager database (read-only).

| Check | Result |
|---|---|
| Policy changes with an audit entry | 51 of 51 (100%) |
| `verify_audit_log_chain` (hash chain, migration 0073) | ok, 90 of 90 rows |

25 further audit rows are saves that changed nothing; they are recorded too.

## Endpoint events reaching the manager

Tool: `tools/performance/Invoke-EventLossTest.ps1` (drops the events) and
`tools/performance/count-event-loss.js` (counts them by message hash).

The test drops 200 numbered emails, each carrying a card number, into the
agent's email-outbox folder. Every one makes the agent record an email DLP
event. The first 100 are dropped while the manager runs. The second 100 are
dropped while the manager is stopped, so they must wait in the agent's
encrypted on-disk queue and upload once it is back.

Run `20261223T090312`:

| Phase | Events made | Events received |
|---|---|---|
| Manager running | 100 | 100 |
| Manager stopped, then restarted | 100 | 100 |
| **Total** | **200** | **200 (capture 100.00%, loss 0.00%)** |

Delay from the agent's event time to receipt at the manager: median 68.8 s,
95th percentile 75.6 s, maximum 75.7 s. This is mostly the agent's upload
interval. No duplicates are possible, because `event_id` is unique.

An earlier run (`20261223T085304`) received nothing. Its subject line held
the word "test" next to the card number, so the detector ignored the card as
a documentation example and made no event. That run measured the test, not
the queue, and is not counted. The script now uses a neutral subject.

## Result

Target met: 100% of policy changes audited with an intact hash chain, and
0% loss of endpoint events, including the events made while the manager was
down.
