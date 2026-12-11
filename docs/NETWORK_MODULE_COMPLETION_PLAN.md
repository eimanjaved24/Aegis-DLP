# Network Module Completion Plan

Phase A of the network module completion: an audit of what exists, and the design for the missing parts. Written on 2026-12-11 against `main` at `2b5327b`. The implementation follows this plan; the results are in `NETWORK_MODULE_COMPLETION_REPORT.md`.

## 1. Repository state found

| Item | Actual state |
|---|---|
| Branch / HEAD | `main` at `2b5327b`, the same as `origin/main`. |
| Working tree | No tracked changes. Untracked: `.kilo/` and `pii_watcher.diff`. Both are preserved and never touched. |
| Network history | `e23983e` (Phase 1) and `0dc4495` (ETW recovery, halving flush, upgrade/restart tooling). The uncommitted network work the brief describes (`feature/windows-blackout-overlay`, `ad3ba6e`) was merged as `0dc4495`. |
| Webcam work | Merged (`516c604`, `e5df4e3`). Nothing is uncommitted. |
| UEBA | Phases 1–5 on `main` (`79447f4` and earlier). Migrations 0044–0055. |
| Latest migration | `0056_screenshot_security.sql`. New work starts at **0057**. |

## 2. What exists

### Agent (`agent/Services/Network*.cs`)

| Area | Implementation |
|---|---|
| Collection | Connection tables are polled every 15 s (TCP and UDP, IPv4 and IPv6, owning PID). ETW Kernel-Network gives connect/establish/close, and ETW DNS-Client (event 3008) gives lookups. ETW recovers with backoff. |
| Tracking | `NetworkTracker`: tuple keys, stable `connection_key` (tuple + PID + process start time), a lifecycle, closes inferred after 2 missed polls, `baseline` rows, and calibration of the ETW port byte order. |
| Domain | Maps an IP to the last domain whose DNS answer contained it (one domain per IP, 10 min). |
| Rules | `NET-BLOCKED-IP`, `NET-BLOCKED-DOMAIN`, `NET-THREAT-INTEL` (the phishing module's URLhaus/PhishTank feeds), `NET-SUSPICIOUS-PORT`, `NET-SENSITIVE-PROCESS`, `NET-HIGH-RATE`, `NET-REPEATED-FAILURE`. |
| Risk | Points per rule, +10 for correlation, a clamp at 100, bands, and a 10-minute cooldown. |
| Delivery | Encrypted queue (20,000 events), upload in batches of 500, and a flush that halves a batch the manager refuses with a 400. Health is reported every 60 s. |

### Manager

| Area | Implementation |
|---|---|
| Ingest | `POST /api/agents/network-events` and `/network-health`. Strict validation: unknown fields are refused, and `schema_version` must be 1. |
| Storage (0043) | `network_events` (shape constraints), `network_connections` (latest state, kept by trigger), `network_health`, incidents created by trigger, and `prune_network_data`. |
| Console | Network Monitoring page and policy settings. |

### UEBA (0044–0055)

The pipeline is:

1. `sync.js` copies source tables into `ueba_events`.
2. SQL builds daily-count baselines (core and specialized modules).
3. Daily detection uses `scoreBaselineObservation`, which runs `analyzeBehavior` → `detectAnomaly` → `processAnomaly`.
4. Results go to `ueba_anomaly_results` and `ueba_persistent_anomalies`.
5. The risk job (`ueba_user_risk_scores`), behavioural alerts and escalations follow.

UEBA is **per user** (a canonical `domain\user`). Risk groups anomalies by **family**, the `activity_type` text before the first `:`. Each family is capped, so a new family is supported without a formula change.

**UEBA does not consume network events at all.**

## 3. What is missing or partial

| # | Item | Gap |
|---|---|---|
| 1 | Traffic monitoring | Metadata only; no volume. |
| 6 | Protocol | Transport only. No application protocol, even an inferred one. |
| 8 | Domain | One domain per IP, no evidence or confidence, and a CDN address gets the last name that resolved to it. |
| 9 | HTTP/HTTPS metadata | Nothing at all. |
| 10 | Flows | No byte or segment counts. |
| 13 | Anomaly | Fixed rules only. No baselines, and no UEBA integration. |
| Identity | User | Network events carry a process but not a user, so UEBA cannot attribute them. |

## 4. Design

### 4.1 Flow statistics (Windows TCP extended statistics)

**Windows API decision.**

| Candidate | Verdict |
|---|---|
| `GetPerTcpConnectionEStats` / `GetPerTcp6ConnectionEStats` with `TcpConnectionEstatsData` | **Chosen.** Native and per connection, for IPv4 and IPv6. Gives `DataBytesOut` / `DataBytesIn` (payload octets, including retransmissions) and `SegsOut` / `SegsIn` (all segments). |
| ETW Kernel-Network send/receive events (10/11/26/27) | Rejected. One event per send means per-packet volume. They are filtered out today. |
| Per-process counters (performance counters / `GetProcessIoCounters`) | Rejected. They are not per connection and include disk I/O. The brief forbids presenting them as connection counters. |
| Packet capture (pktmon / NDIS / Npcap) | Rejected. It is invasive and explicitly out of scope. |

**EStats facts that shape the design:**

- Collection must be enabled per connection with `SetPerTcp[6]ConnectionEStats`, which needs **administrator** rights (the LocalSystem service). Without them, the result is `access_denied`.
- Counting starts when collection is enabled, so bytes exchanged before the agent enabled it are **not counted**. Every measurement carries `flow_counted_since` and `flow_coverage` (`since_first_observation` | `partial`).
- After a connection closes its counters are gone. A closed event carries the **last sample** (`flow_basis = last_sample`); traffic after that sample is not counted.
- **UDP has no per-socket counters**, so `flow_status = unsupported`.
- Windows reports no packet counts, only segments. The fields are named `segments_*`, never "packets".
- Duration comes from observation times (`first_seen_at` / `last_seen_at`), not from a counter.

**Avoiding double counting.** Each counter-bearing event carries cumulative values and a **delta since the previous delivered event for that connection**.

- The reference point moves only when the event is actually queued, so an event dropped by the rate limit loses no delta.
- The server sums deltas per day; `event_id` dedupe makes each delta count once.
- A counter that goes down is a **reset**: `flow_resets` is incremented and the delta restarts from the new cumulative value.
- A connection already open when monitoring starts (a `baseline` row, including after an agent restart) takes its first sample as a **reference with delta 0**. Bytes from before then are never re-counted. Traffic between the last pre-restart report and the restart is under-counted, never doubled.
- PID reuse gives a new `connection_key`, and therefore a new flow.

**Bounds:**

- At most `flow_max_connections` (default 512) connections have collection enabled at once.
- Sampling happens once per poll.
- A `connection_flow` event is emitted at most once per `flow_report_interval_seconds` (default 300) per connection, and only when bytes moved.

### 4.2 HTTP/HTTPS metadata, protocol and domain

**Application protocol.** `app_protocol` is one of http, https, dns, ssh, smtp, ftp, rdp, smb, quic, other, unknown. It comes with `app_protocol_basis` and `app_protocol_confidence`.

- Every classification is **`port_inferred`**: nothing reads payloads, so it is never `observed`.
- Confidence is `low`, or `medium` when a standard port is corroborated (for example 443 with a DNS-attributed name).
- A non-standard port gives `unknown`. The transport fields (`protocol`, `address_family`, `tcp_state`) are unchanged.

**TLS (SNI, version, ALPN, certificate).** Windows has **no non-invasive source**:

- SNI is visible only in the packet.
- Schannel's event logging covers only Schannel clients and needs a system-wide registry change.
- Chromium and Firefox do not use Schannel.
- The only other routes are packet capture or TLS interception, which are out of scope.

So `tls_status = not_collected` on every HTTPS or QUIC connection. The value set is designed to accept `observed` from a future, separately approved collector. Nothing is fabricated.

**HTTPS destination host.** The DNS-attributed domain, labelled as **inferred**, never as SNI. URLs, paths, query strings, headers and bodies are never collected.

**Domain attribution.** For each IP, the agent keeps up to 4 domains seen in DNS answers in the last 10 minutes, with the time and the PID that resolved each. Each connection carries:

- `remote_domain` (the most recent one; existing meaning);
- `remote_domain_basis`: `dns_same_process` | `dns_other_process`;
- `remote_domain_confidence`:
  - `high`: one candidate, resolved by the same process, at most 120 s ago;
  - `medium`: one candidate;
  - `low`: several candidates, i.e. a shared or CDN address;
- `remote_domain_candidates` (the count) and `remote_domain_observed_at`.

Stale mappings expire after 10 minutes, as before.

**User.** `process_user` (`DOMAIN\user`) comes from the process token (`OpenProcessToken` + `LookupAccountSid`), with a `process_user_status`.

### 4.3 New agent rules (configurable, explainable)

| Rule | Default | Severity |
|---|---|---|
| `NET-LARGE-UPLOAD`: one outbound connection to a public address sent ≥ `large_upload_bytes` | 100 MB | medium |
| `NET-SENSITIVE-UPLOAD`: a `sensitive_processes` process sent ≥ `sensitive_upload_bytes` to a public address | 10 MB | high |
| `NET-PROCESS-VOLUME`: one process sent ≥ `process_upload_bytes_per_hour` within 60 min | 500 MB | medium |
| `NET-REPEATED-HIGH-VOLUME`: ≥ `repeated_high_volume_count` large-upload reports from one process to one destination within 60 min | 3 | medium |
| `NET-LARGE-DOWNLOAD`: received ≥ `large_download_bytes`. Informational: **low** severity, 5 points, never alerts on its own. | 1 GB | low |

Uploads count only to public destinations. A download is never treated as malicious.

### 4.4 Network-aware UEBA

**Not via `ueba_events`.** Syncing every connection into `ueba_events` would swamp the core `overall_activity` baselines and change every existing user's UEBA results. Instead, a dedicated stage feeds the **same** statistical engine and the **same** anomaly store:

1. Network events are rolled up into `network_daily_metrics`, one row per (subject, local day, metric). A subject is a device (`endpoint_id`) or a user (canonical id; service accounts excluded). The rollup is done in SQL from `network_events` and `network_destination_history`.
2. A baseline per (subject, metric) is computed over the previous `NETWORK_UEBA_BASELINE_DAYS` (default 30) **observed** days:
   - mean and sample standard deviation, with `sample_count` = the number of observed days;
   - a missing day is a gap, not a zero;
   - the result is stored in `network_baselines`;
   - fewer than 10 observed days gives `insufficient_data`, and nothing is scored.
3. Each completed day is scored with `analyzeBehavior` → `detectAnomaly` (the existing engine and thresholds).
   - Minimum floors per metric suppress trivial deviations.
   - Only increases count, except for the outbound share of traffic, which counts in both directions.
   - Results go to `network_anomalies`, which carries the explainability fields: observed value, expected value, deviation, severity, confidence, reason, and evidence event ids.
4. **User** anomalies of the outbound/behavioural metrics are passed to `processAnomaly` with `activity_type = network:<metric>`, which writes `ueba_anomaly_results` and persistence episodes. The existing risk job scores them as family `network`, with no formula change and the family cap applied.
5. **Device** anomalies at level ANOMALOUS raise one incident (`source = 'network'`). It is unique per device, metric and day.

The job is opt-in (`NETWORK_UEBA_JOB_ENABLED`) and takes the existing `ueba_job_locks` lease. It is idempotent per (subject, metric, day).

**Metrics:**

- connection counts: `outbound_connections`, `inbound_connections`, `failed_connections`;
- destinations and ports: `external_destinations`, `destination_ports`, `new_destinations`, `new_ports`;
- DNS: `dns_queries`, `dns_distinct_names`, `dns_failures`;
- volume: `bytes_sent`, `bytes_received`, `max_connection_bytes_sent`, `outbound_share`;
- time of day: `outbound_connections:block:00-06|06-12|12-18|18-24`;
- per process: `process:<name>:outbound_connections` and `process:<name>:bytes_sent` (the top 10 processes per subject and day).

### 4.5 Data model (migration 0057, additive)

| Change | Detail |
|---|---|
| `network_events` | Accepts `schema_version` 1 or 2. Version 1 rows must leave all new columns null, so older agents are unaffected. Adds the new columns, event type `connection_flow`, the new rule ids, and the vocabulary and consistency constraints. |
| `network_connections` | Adds the latest flow totals, application protocol and user. |
| New tables | `network_destination_history`, `network_daily_metrics`, `network_baselines` and `network_anomalies`. All have RLS like the other network tables, and indexes for the console queries. |
| `network_config` | New keys. |
| Retention | `prune_network_data` extended: aggregates are kept for at least 120 days, because baselines need history. |

No payload or URL column exists. The migration is not applied to hosted.

### 4.6 Console and API

Extend the Network Monitoring page and routes:

- flow columns, showing "not measured" or "unsupported" instead of 0;
- application protocol with its basis and confidence;
- domain confidence;
- user;
- anomalies with their explanation;
- baselines;
- the UEBA contribution;
- the new filters: user, domain, application protocol, anomaly type, severity and time range.

## 5. Performance risks and mitigations

| Risk | Mitigation |
|---|---|
| EStats syscalls per poll | Capped at `flow_max_connections`. Only established TCP connections with a remote endpoint are sampled. |
| Token lookups | Once per process (cached with the process info). |
| Event volume | `connection_flow` is emitted only on change, at most once per interval. The existing per-minute rate limit is kept, and the delta reference survives drops. |
| Server rollup cost | One SQL rollup per day per run, using existing indexes plus an endpoint/day index. The history table is upserted only for new outbound public connections. |
| Database growth | About 40 metric rows per subject per day. Anomalies only for SUSPICIOUS and above. Both are pruned. |

## 6. Privacy boundaries

- No payloads, URLs, query strings, headers, cookies, bodies or TLS contents.
- No decryption, proxy or certificate installation.
- User names are the Windows account of the owning process, the same kind of identity the file and clipboard events already carry.
- Evidence carries event ids, process names, hosts and counts only.

## 7. Test strategy

| Layer | What |
|---|---|
| Agent unit tests (fakes) | Flow deltas, resets, restart reference, closure, PID reuse, IPv4/IPv6 rows, unavailable and access-denied counters, the volume rules, the protocol classifier, domain attribution expiry and ambiguity, the v2 event shape, delta survival under the rate limit, queue persistence and batch retry (existing tests kept). |
| Agent Windows integration | The real EStats call against a loopback socket the test opens: either measured (elevated) or `access_denied` (not elevated), asserted honestly. The real token lookup for the test's own process. |
| Server (PGlite with every migration) | v1/v2 validation, older-agent compatibility, constraints, dedupe, the connection trigger flow totals, the rollup, baselines (sufficient and insufficient data), anomaly detection with floors and direction, UEBA forwarding through the real `processAnomaly`, idempotent reruns (no duplicate anomaly, incident or UEBA row), retention, routes and authorization. |
| End to end | Agent-built v2 events (a fixture produced by the agent test) → the route → DB → rollup → anomaly → `ueba_anomaly_results` → the risk inputs. |
| Not run here | Installed-service tests, live ETW or EStats with elevation, hosted. These need an approved disposable machine. |
