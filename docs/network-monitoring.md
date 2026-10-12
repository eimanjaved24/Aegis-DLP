# Network Monitoring (Phase 1)

Endpoint network **metadata** monitoring for Windows agents: which process
connected to which address and port, over TCP or UDP, when connections open,
change state and close, which names the Windows resolver looked up, and
explainable, rule-based alerts with a deterministic 0-100 risk score.

**Monitoring and alerting only.** Nothing in this module blocks a
connection, changes the Windows Firewall, or terminates a process. The
policy type has no blocking setting and the API refuses one.

**Metadata only.** No packet capture, no payloads, no byte counts, no URLs,
no HTTP headers, no TLS / HTTPS inspection, no command lines.

## Requirement status

| Capability | Status | Notes |
|---|---|---|
| Connection-table polling (TCP v4/v6, UDP v4/v6, owning PID) | Done, live-verified | `GetExtendedTcpTable` / `GetExtendedUdpTable` (IP Helper), never `netstat`. |
| Process attribution (name, PID, start time, optional path) | Done, live-verified | PID-reuse safe (start time checked). Non-elevated: other users' / service processes are `access_denied`. |
| Connection lifecycle (observed / state change / closed) | Done, live-verified | Close is **inferred** after 2 consecutive snapshots without the connection unless ETW observed it. |
| UDP endpoints | Done, live-verified | Local endpoint + owner only: Windows keeps no UDP peer, so none is ever reported. |
| ETW TCP connect / establish / close (Kernel-Network) | Implemented, **not live-verified** | Needs Administrator / LocalSystem (the agent service). Reported `access_denied` when not allowed (verified). |
| DNS lookups (DNS-Client ETW 3008) | Implemented, **not live-verified** | Same privilege requirement. Windows resolver only. |
| Domain attribution of connections | Implemented, not live-verified | Only from a DNS answer this agent saw (needs DNS ETW). |
| Detection rules with rule ids, evidence, cooldown | Done, live-verified | See below. |
| Deterministic risk score 0-100 | Done | Factors always add up to the score (checked by API and database). |
| Threat-intel matching | Done (reuse only) | URLhaus / PhishTank host sets of the phishing module; nothing new downloaded. |
| Durable bounded queue, authenticated upload, idempotent ingest | Done, live-verified | Encrypted queue (20,000 events), `event_id` unique. |
| Telemetry health per source | Done, live-verified | `healthy`, `running`, `starting`, `disabled`, `access_denied`, `unsupported`, `failed`, `stale`, `not_loaded`. |
| Console page, policy settings | Done, live-verified (headless Edge, local stack) | Network Monitoring page; Policies -> Network monitoring. |
| Retention | Done | Hourly prune, longest `retention_days` of any policy (default 30). |
| Blocking / firewall changes | **Not implemented by design** | Phase 1 is alerting only. |
| Anomaly / baseline ML | **Not implemented** | Rules only. |
| Byte counts, packet capture, TLS inspection | **Not implemented** | No real source used; never claimed. |

## Data sources

| Source | What it gives | Privilege | Notes |
|---|---|---|---|
| `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` | Local / remote address and port, TCP state, owning PID (IPv4 + IPv6) | None | Polled every `poll_interval_seconds` (default 15). A connection shorter than the interval can be missed, or seen only as a `TIME_WAIT` row with PID 0 (owner `unknown`). |
| `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` | Local address and port, owning PID | None | No remote address exists in this table. |
| ETW `Microsoft-Windows-Kernel-Network` {7DD42A49-5329-4832-8DFD-43D979153A88} | Event ids 12/28 connect attempted, 15/31 established, 13/29 closed (IPv4/IPv6): PID, saddr, daddr, sport, dport | Administrator / LocalSystem or Performance Log Users | Send / receive events (10/11/26/27) are filtered out (volume; and byte counts are not collected). Exact open / close time between polls. |
| ETW `Microsoft-Windows-DNS-Client` {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} | Event 3008 query completed: QueryName, QueryType, QueryStatus, QueryResults | Same | Only queries through the Windows resolver: DNS-over-HTTPS / TLS done by a browser, and answers cached inside an application, are not seen. |

The ETW event ids and field names were checked against the provider
manifests on Windows 10 19045 (`wevtutil gp ... /ge /gm`). The ETW session is
`AegisDlp-Network`; a stale session left by a crashed agent is replaced, never
duplicated.

**Port byte order (ETW).** The Kernel-Network manifest declares `sport` /
`dport` as `win:UInt16` with out-type `win:Port` (network byte order on the
wire). Whether the ETW library has already converted them could not be
verified without an elevated session, so the tracker calibrates: an ETW
record whose ports match a connection-table entry only one way round votes
for that byte order; after 20 agreeing records the order is fixed. Health
shows `port byte order: host | network (swapped) | not calibrated`.

## Architecture and data flow

```
IP Helper connection tables ----(poll, thread pool)----.
ETW Kernel-Network / DNS-Client --(bounded channel 5000, drops counted)--.
                                                        v
                           NetworkTracker (pure, bounded 20,000)
                           - tuple-keyed state, baseline on first snapshot
                           - state changes, inferred / observed closes
                           - DNS answer -> IP -> domain map (10 min)
                                                        v
                           NetworkAnalyzer (rules, risk, cooldown)
                                                        v
                           NetworkEventBuilder (privacy: no path unless allowed)
                                                        v
            rate limit (event_rate_limit_per_minute; alerts always kept)
                                                        v
            NetworkEventQueue (%ProgramData%\EndpointDLP\network-events-queue.jsonl, DPAPI, 20,000)
                                                        v
    POST /api/agents/network-events (<= 500 per batch, every 20 s)   POST /api/agents/network-health (every 60 s)
                                                        v
    network_events --trigger--> network_connections (latest state)
                   --trigger--> incidents + alerts (source 'network', 10-minute dedupe)
    network_health (latest per endpoint)
```

Agent files: `agent/Services/NetworkConnectionTable.cs` (tables, addresses,
process resolver), `NetworkEtwSource.cs`, `NetworkMonitoring.cs` (settings,
tracker, analyzer, event builder), `NetworkMonitor.cs` (service, queue),
`agent/Models/NetworkModels.cs`. Manager: migration
`0043_network_monitoring.sql`, `manager/server/src/lib/networkMonitoring.js`,
`src/routes/networkMonitoring.js`, `src/lib/networkRetention.js`, agent routes
in `src/routes/agents.js`. Console: `NetworkMonitoringPage.jsx`,
`NetworkSecuritySettings.jsx`, `lib/networkConfig.js`.

## Events

`event_type`: `connection_observed`, `connection_state_changed`
(reported transitions: to `established`, `close_wait`, `time_wait`; others
are tracked silently), `connection_closed`, `udp_endpoint_observed`,
`udp_endpoint_closed`, `dns_query`.

Fields per connection event: `connection_key` (stable hash of the tuple and
the owning process's PID + start time), `protocol`, `address_family`,
`local_ip` / `local_port` / `local_scope`, `remote_ip` / `remote_port` /
`remote_scope` (TCP only), `remote_domain` (only when a DNS answer seen by
this agent returned that address), `tcp_state`, `previous_state`,
`direction` (`outbound`, `inbound`, `listen`, `unknown`; inbound = the local
port is listened on by the same machine), `closed_basis` (`observed` = ETW
close event, `inferred` = missing from consecutive snapshots; `last_seen_at`
is the last observation, not a close time), `baseline` (present in the first
snapshot after monitoring started -- existed before, not new),
`first_seen_at`, `last_seen_at`, `observation_count`, `sources`,
`process_id`, `process_name`, `process_path` (only with `process_paths`),
`process_start_time`, `process_status` (`resolved`, `exited`,
`access_denied`, `system`, `unknown`), `telemetry_confidence` (`high` from the
connection table, `medium` from ETW), `policy_decision` (`allow` | `alert`),
`detections[]`, `risk_score`, `risk_band`, `risk_factors[]`, `alert`.

DNS events carry `dns_query_name` (normalized, punycode), `dns_query_type`
(A, AAAA, CNAME, ... or TYPEn), `dns_status`, `dns_response_addresses`
(at most 16 IPs; CNAME targets are not kept). The same lookup by the same
process within 60 s is reported once.

Scopes: `loopback`, `link_local`, `private` (RFC 1918, CGNAT 100.64/10,
fc00::/7), `public`, `unspecified`, `multicast`. IPv4-mapped IPv6 addresses
are normalized to IPv4.

## Detection rules and risk

| Rule | Points | Severity | When |
|---|---|---|---|
| `NET-BLOCKED-IP` | 50 | high | A new / established connection's remote address is in `blocked_ips` (IP or CIDR). |
| `NET-BLOCKED-DOMAIN` | 50 | high | A blocked domain (or subdomain) was resolved, or a connection's attributed domain is blocked. |
| `NET-THREAT-INTEL` | 45 | high | The domain, or a public remote IP, is listed by URLhaus / PhishTank (only when the feeds are loaded and not stale). Shared hosting can cause false matches. |
| `NET-SUSPICIOUS-PORT` | 20 | medium | Outbound TCP to a public address on a `suspicious_ports` port (default 23, 1337, 4444, 5555, 6667, 31337). |
| `NET-SENSITIVE-PROCESS` | 25 | medium | A `sensitive_processes` process made an outbound TCP connection to a public address. |
| `NET-HIGH-RATE` | 20 | medium | One process opened `max_new_connections_per_minute` (default 120) new outbound connections within 60 s (baseline rows excluded). |
| `NET-REPEATED-FAILURE` | 15 | medium | `failed_attempts_threshold` (default 5) outbound TCP connections from one process to one target closed within 5 minutes without ever reaching `established`. |

Two or more rules on one event add `correlation:multiple` (+10). The total is
capped at 100 with an explicit `score:clamp` factor, so the listed factors
always add up to the score. Bands: < 25 low, < 50 medium, < 75 high, else
critical.

Precedence: `excluded_processes` are never collected; an `allowed_ips` /
`allowed_domains` entry that is **more specific** than the matching blocked
entry suppresses every destination rule for that event (a /32 allow inside a
/24 block wins; a /32 block inside a /24 allow wins). The same entry in both
lists is refused.

`alert` is set when a rule fires for a (rule, process, target) not alerted in
the last 10 minutes **and** the score is at least `alert_min_risk` (default 50)
or a high-severity rule fired. The manager makes each alerting event an
incident (`source = 'network'`, `action_taken = 'logged'`) and suppresses an
identical incident within 10 minutes. Every incident summary says
"heuristic indicator, not proof of compromise".

## Policy: `monitor_network` (`policies.network_config`)

All keys optional; defaults in brackets. An invalid value is refused by the
API and by a table constraint.

| Key | Default | Range |
|---|---|---|
| `poll_interval_seconds` | 15 | 5-300 |
| `protocols` | `["tcp","udp"]` | non-empty subset |
| `include_loopback` | false | |
| `include_listeners` | true | |
| `etw_connections` | true | |
| `dns_monitoring` | true | |
| `process_paths` | false | full paths can contain user names |
| `blocked_ips`, `allowed_ips` | [] | IPv4 / IPv6 or CIDR, <= 500, normalized (host bits cleared), no zone index |
| `blocked_domains`, `allowed_domains` | [] | host names, <= 500, lowercased, IDN -> punycode; subdomains match |
| `suspicious_ports` | 23, 1337, 4444, 5555, 6667, 31337 | <= 100 ports |
| `sensitive_processes`, `excluded_processes` | [] | file names (not paths), <= 200 |
| `threat_intel` | true | |
| `max_new_connections_per_minute` | 120 | 10-100000 |
| `failed_attempts_threshold` | 5 | 2-1000 |
| `event_rate_limit_per_minute` | 600 | 60-100000; excess non-alert events are counted as dropped |
| `alert_min_risk` | 50 | 0-100 |
| `retention_days` | 30 | 1-365 |

The agent applies the first enabled `monitor_network` policy it receives;
with none, monitoring is off, ETW is stopped and nothing is collected.

## Telemetry health

Every 60 s the agent reports, per source (`connection_table`,
`etw_kernel_network`, `etw_dns_client`, `threat_intel`): status, detail,
last success, consecutive failures and ETW events lost; plus tracked TCP /
UDP counts, queue depth, events emitted / dropped, collector restarts, last
upload and last event. A failed table read is reported as `failed` and is
**never** treated as "every connection closed". "No activity" is
distinguishable from "not working": a healthy source with no events means no
matching activity. The console marks an endpoint whose last report is older
than 5 minutes.

## Privacy

* No payloads, byte counts, URLs, HTTP / TLS data, or command lines; the API
  refuses any field it does not know.
* Process path only when `process_paths` is on (off by default).
* `excluded_processes` are dropped on the agent before anything is queued.
* Console reads need a signed-in role (RLS mirrors the API); `anon` has no
  access to the three tables.
* Retention: events older than the policy's `retention_days` are deleted
  hourly, with closed connection rows.

## Performance safeguards

* Snapshot read on a thread-pool thread; measured on the development machine
  (Windows 10 19045, 318 endpoints): read 1.5 ms median, diff 0.5 ms median,
  first cycle ~100 ms (process look-ups, then cached 5 min).
* Tracked connections, recently-closed set, DNS maps, rule windows and
  cooldowns are all bounded (10,000-20,000 entries); overflow is counted.
* ETW records go through a bounded channel (5,000, drop-on-full, counted);
  the monitor drains at most 2,000 per second.
* Per-minute event rate limit (alerts always pass); encrypted queue capped at
  20,000 events; uploads in batches of 500.
* Port-order calibration stops scanning once settled.
* Any collector exception is logged and the loop continues; it never stops
  the agent or another module.

## Blind spots

* Connections shorter than the poll interval are missed without ETW (or seen
  only as an ownerless `TIME_WAIT` row).
* No ETW without Administrator / LocalSystem: no DNS, no domain attribution,
  no exact open / close times.
* Encrypted DNS (DoH / DoT) inside applications is invisible to DNS-Client
  ETW; domain rules then never match those connections.
* CDN / shared-hosting addresses map to many domains; the attributed domain
  is the last one this agent saw resolve to that address.
* Processes of other users / services resolve as `access_denied` unless the
  agent runs as LocalSystem.
* No byte counts, so no volume-based exfiltration detection.
* Loopback traffic is excluded by default.
* VPN / tunnel traffic appears as connections to the tunnel endpoint.

## Verification performed

* Agent unit tests (fakes, labelled) for addresses, tracking, rules, risk,
  policy, events, queue, monitor; Windows integration tests against the real
  connection tables with sockets the test opens (TCP v4/v6, UDP, PID), the
  real process resolver, and a real ETW start (reports `access_denied` when
  not elevated).
* Server tests on PGlite with every migration: API / table validation,
  idempotent ingest through the agent route, latest-state trigger, incidents
  and dedupe, health, retention, RLS / grants, query parsing, agent <-> server
  field contract; console form <-> API round-trip.
* Live (local Supabase stack, not the hosted project): the real
  `NetworkMonitor` (scratch harness, non-elevated) fetched its policy from a
  real manager, tracked loopback TCP, a listener, a UDP endpoint, an outbound
  connection to a blocked public IP and failed attempts to a TEST-NET address
  on a suspicious port; events, connection states, two deduplicated incidents
  and honest health (`access_denied` ETW, `not_loaded` threat intel) reached
  the database and the console (headless Edge walkthrough).
* Not verified: ETW collection and DNS (no elevated session was available),
  the agent running as the installed service.
