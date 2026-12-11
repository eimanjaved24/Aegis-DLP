# Network Monitoring

Endpoint network **metadata** monitoring for Windows agents: which process
(and Windows account) connected to which address and port, over TCP or UDP,
when connections open, change state and close, how many bytes each TCP
connection moved (Windows TCP statistics), which names the Windows resolver
looked up, explainable rule-based alerts with a deterministic 0-100 risk
score, and per-device / per-person behaviour baselines and anomalies that
feed UEBA.

Phase 1 (migration 0043) and the completion work (migration 0057, agent event
schema 2) are both described here; the completion report is
`docs/NETWORK_MODULE_COMPLETION_REPORT.md`.

**Monitoring and alerting only.** Nothing in this module blocks a
connection, changes the Windows Firewall, or terminates a process. The
policy type has no blocking setting and the API refuses one.

**Metadata only.** No packet capture, no payloads, no URLs (so no query
strings or fragments), no HTTP headers, cookies or bodies, no TLS / HTTPS
inspection or decryption, no certificates installed, no proxy, no browser
instrumentation, no command lines. Byte counts are TCP counters Windows keeps
per connection, read only when the policy allows it.

## Requirement status

| Capability | Status | Notes |
|---|---|---|
| Connection-table polling (TCP v4/v6, UDP v4/v6, owning PID) | Done, live-verified | `GetExtendedTcpTable` / `GetExtendedUdpTable` (IP Helper), never `netstat`. |
| Process attribution (name, PID, start time, optional path) | Done, live-verified | PID-reuse safe (start time checked). Non-elevated: other users' / service processes are `access_denied`. |
| Connection lifecycle (observed / state change / closed) | Done, live-verified | Close is **inferred** after 2 consecutive snapshots without the connection unless ETW observed it. |
| UDP endpoints | Done, live-verified | Local endpoint + owner only: Windows keeps no UDP peer, so none is ever reported. |
| ETW TCP connect / establish / close (Kernel-Network) | Done, **live-verified** (installed LocalSystem service, 2026-10-14) | Needs Administrator / LocalSystem (the agent service). Reported `access_denied` when not allowed (verified). |
| DNS lookups (DNS-Client ETW 3008) | Done, **live-verified** (2026-10-14) | Same privilege requirement. Windows resolver only. |
| ETW session recovery (restart with backoff), honest `failed` status | Implemented; deterministic tests of the real source with fake sessions (early failure, stale threads, short-lived sessions); **live-verified**: `logman stop` -> restarted in ~10 s | `Verify-NetworkMonitoring.ps1 -Step EtwRecovery`. |
| Domain attribution of connections | Implemented; DNS answers live-verified, attribution itself not checked live | Only from a DNS answer this agent saw (needs DNS ETW). |
| Detection rules with rule ids, evidence, cooldown | Done, live-verified | See below. |
| Deterministic risk score 0-100 | Done | Factors always add up to the score (checked by API and database). |
| Threat-intel matching | Done (reuse only) | URLhaus / PhishTank host sets of the phishing module; nothing new downloaded. |
| Durable bounded queue, authenticated upload, idempotent ingest | Done, live-verified | Encrypted queue (20,000 events), `event_id` unique. |
| Telemetry health per source | Done, live-verified | `healthy`, `running`, `starting`, `disabled`, `access_denied`, `unsupported`, `failed`, `stale`, `not_loaded`. |
| Console page, policy settings | Done, live-verified (headless Edge, local stack) | Network Monitoring page; Policies -> Network monitoring. |
| Retention | Done | Hourly prune, longest `retention_days` of any policy (default 30). |
| Per-connection traffic volume (bytes / segments sent and received) | Implemented (0057); counters unit-tested with fakes, row layout tested; **real counters not verified** (no elevated test run) | TCP extended statistics (`GetPerTcp[6]ConnectionEStats`), needs LocalSystem; `access_denied` otherwise (verified non-elevated). TCP only. |
| Flow records (`connection_flow`), deltas, closed-connection last sample | Implemented (0057) | Each byte reported once; see "Traffic volume". |
| Process user (Windows account) | Implemented (0057); real token lookup tested for the test's own process | Process token -> SID -> account; `access_denied` for processes the agent can't open. |
| Application protocol | Implemented as **port inference** only (0057) | `https` etc. from the port, confidence low / medium; never "observed". |
| HTTP / HTTPS metadata (host, URL, method, TLS SNI / version) | **Not available** (`tls_status = not_collected`) | No non-invasive Windows source; the DNS-attributed domain (with evidence) is the host evidence. |
| Volume rules | Implemented (0057) | NET-LARGE-UPLOAD, NET-SENSITIVE-UPLOAD, NET-PROCESS-VOLUME, NET-REPEATED-HIGH-VOLUME, NET-LARGE-DOWNLOAD (informational). |
| Behaviour baselines and anomalies (device and person) | Implemented (0057), PGlite-tested; opt-in job | Daily roll-up, baselines over observed days, UEBA statistics; see "Network behaviour analytics". |
| UEBA integration | Implemented (0057) | A person's counted anomalies become `network:<metric>` UEBA anomaly results; risk formula unchanged. |
| Blocking / firewall changes | **Not implemented by design** | Alerting only. |
| Packet capture, TLS inspection | **Not implemented by design** | Never claimed. |

## Data sources

| Source | What it gives | Privilege | Notes |
|---|---|---|---|
| `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` | Local / remote address and port, TCP state, owning PID (IPv4 + IPv6) | None | Polled every `poll_interval_seconds` (default 15). A connection shorter than the interval can be missed, or seen only as a `TIME_WAIT` row with PID 0 (owner `unknown`). |
| `GetExtendedUdpTable(UDP_TABLE_OWNER_PID)` | Local address and port, owning PID | None | No remote address exists in this table. |
| ETW `Microsoft-Windows-Kernel-Network` {7DD42A49-5329-4832-8DFD-43D979153A88} | Event ids 12/28 connect attempted, 15/31 established, 13/29 closed (IPv4/IPv6): PID, saddr, daddr, sport, dport | Administrator / LocalSystem or Performance Log Users | Send / receive events (10/11/26/27) are filtered out (volume; and byte counts are not collected). Exact open / close time between polls. |
| ETW `Microsoft-Windows-DNS-Client` {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} | Event 3008 query completed: QueryName, QueryType, QueryStatus, QueryResults | Same | Only queries through the Windows resolver: DNS-over-HTTPS / TLS done by a browser, and answers cached inside an application, are not seen. |
| `SetPerTcpConnectionEStats` / `SetPerTcp6ConnectionEStats` + `GetPerTcp[6]ConnectionEStats`, `TcpConnectionEstatsData` (iphlpapi) | Per TCP connection: `DataBytesOut` / `DataBytesIn` (payload octets incl. retransmissions), `SegsOut` / `SegsIn` (all segments) | Administrator / LocalSystem to enable collection | Enabled per connection (max `flow_max_connections`); counting starts when enabled; counters vanish with the connection. No UDP equivalent. |
| `OpenProcessToken` + `GetTokenInformation(TokenUser)` -> `SecurityIdentifier.Translate` | Owning process's account (DOMAIN\\user) | Same as process attribution | SID -> name cached (1,024). Never taken from the console user. |

The ETW event ids and field names were checked against the provider
manifests on Windows 10 19045 (`wevtutil gp ... /ge /gm`). The ETW session is
`AegisDlp-Network`; a stale session left by a crashed agent is replaced, never
duplicated.

**Port byte order (ETW).** The Kernel-Network manifest declares `sport` /
`dport` as `win:UInt16` with out-type `win:Port` (network byte order on the
wire). Whether the ETW library has already converted them could not be
verified live without an elevated session. Static evidence: in TraceEvent
3.1.13 only the legacy kernel `TcpIpTraceData` parser byte-swaps ports; the
manifest (registered / dynamic) parser this agent uses has no port
conversion, so the raw network-order value arrives and the agent swaps it.
As a safety net the tracker calibrates at run time: an ETW record whose
ports match a **connection-table** row only one way round votes for that
byte order (entries ETW opened itself never vote); after 20 agreeing records
the order is fixed. Health shows `port byte order: host | network (swapped)
| not calibrated`. Until calibrated, a wrong order would show up as ETW
connections that never match a table row (closed as inferred after two
polls).

### Coverage: polling alone vs polling + ETW

| Observation | Connection tables only (any account) | + ETW (LocalSystem / Administrator) |
|---|---|---|
| Long-lived TCP connections, listeners, UDP endpoints | Yes, within one poll interval | Yes |
| Connections shorter than the poll interval (default 15 s) | Usually missed; sometimes an ownerless `TIME_WAIT` row | Yes (connect / established / close events) |
| Exact open / close time | No (`closed_basis = inferred`, last-seen time) | Yes (`closed_basis = observed`) |
| Failed outbound attempts | Only if `SYN_SENT` lasts across a poll | Yes (attempt without established) |
| DNS lookups, domain of a connection | No | Yes (Windows resolver only) |
| Process of another user / a service | Only as LocalSystem (`access_denied` otherwise) | Same |

### Privileges and diagnosing ETW failures

A real-time ETW session needs Administrator, LocalSystem or membership in
Performance Log Users. The installed service runs as LocalSystem; a
development shell (even an administrator account without elevation) does
not. Health per ETW source:

| Status / detail | Meaning | What to do |
|---|---|---|
| `running`, `port byte order: ...` | Session up, events flowing | -- |
| `access_denied` | Windows refused the session (not elevated) | Run the agent as the installed service; `sc qc EndpointDLPAgent` should show `LocalSystem` |
| `unsupported` | The provider or session API is not available | Check `logman query providers Microsoft-Windows-Kernel-Network` |
| `failed`, `the ETW session stopped unexpectedly` | Session stopped from outside (e.g. `logman stop`) or by Windows | The agent restarts it: at once, then 1, 2, 4 ... 10 min after the previous attempt, until a session stays up 5 min; each attempt counts in `collector_restarts` |
| `failed`, `event processing stopped (...)` | Processing thread error | Same automatic restart; look for `[NETWORK]` lines in `%ProgramData%\EndpointDLP\logs\agent.log` |
| `disabled` | Turned off by the policy, or no policy | -- |
| `events_lost` > 0 | ETW buffers overflowed or the agent's 5,000-record channel was full | Rare at normal rates; persistent loss means very high connection churn |

`access_denied` and `unsupported` are conditions of the machine and are not
retried in a loop; they change on a policy change or service restart. Only
one session named `AegisDlp-Network` exists: a session left by a crashed
agent is replaced when the agent starts (`logman query -ets` lists it).

### Validating an installed agent (operators)

`agent/tools/Verify-NetworkMonitoring.ps1`, from an elevated Windows
PowerShell 5.1 prompt, after installing the current build and enabling a
`monitor_network` policy for the endpoint.

**Upgrade and restart paths (tamper protection).** The agent refuses a
plain `Stop-Service` / `Restart-Service` / `sc stop`: it crash-exits so
Service Recovery brings it back, and the restart is reported as a critical
`tamper_attempt` alert (README section 11). Use only these paths; all of
them go through `agent/tools/AgentServiceLifecycle.ps1`, which writes the
same markers the console's `restart_agent` command does:

| Task | Command (elevated) | What happens |
|---|---|---|
| Upgrade an installed agent | `agent\install.ps1` (no arguments) | Publish; **authorized stop** of the old service (`authorized-stop.marker` + `expected-restart.marker`, Service Recovery off so the SCM cannot restart the old binary mid-copy); copy binaries; `sc config` keeps the installed manager URL and flags; **sanctioned start** (recovery back on, waits until the agent consumes `expected-restart.marker`). Identity, policy cache and queues are kept. If the copy fails, the old build is started again the same way. |
| Restart the service | Console: Endpoints -> `restart_agent` (preferred, audited), or `agent\tools\Restart-Agent.ps1` | Authorized stop + sanctioned start as above; fails if the agent logged a `[TAMPER]` line. |
| Uninstall | `agent\uninstall.ps1 -UninstallToken ...` | Token verified by the manager, recovery off, authorized stop (unchanged). |

Markers are never left behind: one the agent did not consume is removed
with a warning (a stale `authorized-stop.marker` would let a later
unauthorized stop through silently). Restarting through any of these is
not an ETW recovery test: `-Step EtwRecovery` stops only the ETW session.

```
..\install.ps1                                  # upgrade in place, from agent\tools
.\Verify-NetworkMonitoring.ps1 -Step Status
.\Verify-NetworkMonitoring.ps1 -Step Generate
.\Verify-NetworkMonitoring.ps1 -Step Check -ManagerEnv ..\..\manager\server\.env   # ~2 min later
.\Verify-NetworkMonitoring.ps1 -Step EtwRecovery
.\Verify-NetworkMonitoring.ps1 -Step Restart
```

It uses only local, harmless activity (a listener on the machine's own LAN
address, short-lived connections to it, one UDP socket, lookups of
example.com / .org / .net), never changes the firewall, and reads the
manager database read-only. Each step writes a PASS / FAIL report to
`%TEMP%\AegisDlp-VerifyNetwork`.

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
are tracked silently), `connection_closed`, `connection_flow` (schema 2:
periodic volume report of an open TCP connection, `source_type tcp_estats`),
`udp_endpoint_observed`, `udp_endpoint_closed`, `dns_query`.

`schema_version` 2 (agents from 0057) adds, on connection events:
`process_user` / `process_user_status` (`resolved`, `access_denied`,
`unknown`, `not_available`); domain evidence `remote_domain_basis`
(`dns_same_process` | `dns_other_process`), `remote_domain_confidence`
(`high`: one candidate, same process, answer <= 120 s old; `medium`: one
candidate; `low`: several names resolved to this address -- shared hosting /
CDN), `remote_domain_candidates` (1-4), `remote_domain_observed_at`;
`app_protocol` / `app_protocol_basis` (`port_inferred`, or `none` for
`unknown`) / `app_protocol_confidence` (`low`, `medium` when a web port is
corroborated by a DNS name); `tls_status` (`not_collected` for https / quic,
else `not_applicable`); `established_seen` on closed TCP events; and the
flow fields of "Traffic volume". Version 1 events stay valid; on version 1
every new field must be absent (API and table).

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

Volume rules (schema 2; only MEASURED counters, only uploads to public
addresses not on an allow list, each fires when a connection CROSSES its
threshold, so once per connection):

| Rule | Points | Severity | When |
|---|---|---|---|
| `NET-LARGE-UPLOAD` | 25 | medium | One connection has sent `large_upload_mb` (100). |
| `NET-SENSITIVE-UPLOAD` | 40 | high | A `sensitive_processes` process has sent `sensitive_upload_mb` (10) on one connection. |
| `NET-PROCESS-VOLUME` | 25 | medium | One process sent `process_upload_mb_per_hour` (500) within 60 minutes (sum of reported deltas). |
| `NET-REPEATED-HIGH-VOLUME` | 20 | medium | `repeated_high_volume_count` (3) connections from one process to one destination crossed the large-upload size within 60 minutes. |
| `NET-LARGE-DOWNLOAD` | 5 | low | One connection received `large_download_mb` (1024). Informational: never alerts by itself. |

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
| `flow_statistics` | true | TCP byte counters (needs LocalSystem) |
| `flow_report_interval_seconds` | 300 | 60-3600 |
| `flow_max_connections` | 512 | 16-4096 connections measured at once |
| `large_upload_mb` | 100 | 1-102400 |
| `sensitive_upload_mb` | 10 | 1-102400 |
| `large_download_mb` | 1024 | 1-1048576 |
| `process_upload_mb_per_hour` | 500 | 1-1048576 |
| `repeated_high_volume_count` | 3 | 2-100 |

The agent applies the first enabled `monitor_network` policy it receives;
with none, monitoring is off, ETW is stopped and nothing is collected.

## Telemetry health

Every 60 s the agent reports, per source (`connection_table`,
`etw_kernel_network`, `etw_dns_client`, `threat_intel`, and from schema-2
agents `flow_statistics` with `flows_measured`): status, detail,
last success, consecutive failures and ETW events lost; plus tracked TCP /
UDP counts, queue depth, events emitted / dropped, collector restarts, last
upload and last event. A failed table read is reported as `failed` and is
**never** treated as "every connection closed". "No activity" is
distinguishable from "not working": a healthy source with no events means no
matching activity. The console marks an endpoint whose last report is older
than 5 minutes.

## Privacy

* No payloads, URLs, HTTP / TLS data, cookies, credentials, or command lines;
  the API refuses any field it does not know. Byte counts are per-connection
  totals Windows keeps -- they say how much, never what.
* The process user is the account in the process token (needed to attribute
  behaviour to a person). Behaviour analytics name people: they are readable
  only by admin / auditor / super_admin, like UEBA.
* Process path only when `process_paths` is on (off by default).
* `excluded_processes` are dropped on the agent before anything is queued.
* Console reads need a signed-in role (RLS mirrors the API); `anon` has no
  access to the three tables.
* Retention: events older than the policy's `retention_days` are deleted
  hourly, with closed connection rows.

## Performance safeguards

* Snapshot read on a thread-pool thread; measured on the development machine
  (Windows 10 19045, i5-7200U): 197-318 endpoints, read 1.1-1.5 ms median,
  diff 0.3-0.5 ms median, first cycle 50-100 ms (process look-ups, then
  cached 5 min); about 2-3 ms CPU per poll in steady state.
* Tracked connections, recently-closed set, DNS maps, rule windows and
  cooldowns are all bounded (10,000-20,000 entries); overflow is counted.
* ETW records go through a bounded channel (5,000, drop-on-full, counted);
  the monitor drains at most 2,000 per second.
* Per-minute event rate limit (alerts always pass); encrypted queue capped at
  20,000 events; uploads in batches of 500.
* Port-order calibration stops scanning once settled.
* A failed ETW session is restarted with backoff (1 to 10 min after the
  previous attempt, reset only by a session that stayed up 5 min), never in a
  tight loop.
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
* Byte counts need LocalSystem; without it volume is `access_denied` and the
  volume rules / volume baselines have no input. Bytes a connection moved
  before its counters were enabled (first poll, or before the agent started:
  `flow_coverage partial`) are not counted; after a connection closes, bytes
  since its last sample are lost (`flow_basis last_sample`). UDP and QUIC
  volume is not available.
* The application protocol is a guess from the port: HTTPS on port 8443 or a
  non-web service on 443 is mislabelled; nothing confirms it. No HTTP host,
  URL, method or TLS SNI / version exists without packet inspection.
* Loopback traffic is excluded by default.
* VPN / tunnel traffic appears as connections to the tunnel endpoint.

## Traffic volume (flows)

For every TCP connection in a data-carrying state (established, closing
states), up to `flow_max_connections`, the agent enables Windows TCP
extended statistics once (`SetPerTcp[6]ConnectionEStats`,
`TcpConnectionEstatsData`, `EnableCollection = TRUE`) and reads the counters
each poll. The row passed is the connection's own `MIB_TCPROW` /
`MIB_TCP6ROW` (a dual-stack socket's IPv4-mapped peer is looked up in the
IPv6 table).

* Counted from: the moment collection was enabled (`flow_counted_since`).
  A connection first seen in the poll that enabled it is
  `since_first_observation`; one that existed when monitoring started is
  `partial`, and its first sample is a **reference** (delta 0), so bytes a
  previous agent run may already have reported are never counted twice.
* Delta reference: `bytes_*_delta` = cumulative minus what the last
  **queued** event of that connection carried. The reference moves only when
  an event is queued, so an event dropped by the rate limit loses nothing.
* A counter that goes down is a reset (`flow_resets` + 1): what was not yet
  reported is carried into the next delta and counting restarts.
* `connection_flow` is emitted when bytes moved and `flow_report_interval_seconds`
  passed; the closed event carries the last sample (`flow_basis last_sample`).
  Summing every event's delta of a connection gives its total once.
* `access_denied` (not elevated) is retried at most every 10 minutes and
  shown in health; `not_collected` (limit reached or policy off),
  `unavailable` (connection gone before it could be read) and `unsupported`
  (UDP) carry no numbers -- a missing measurement is never a zero.
* Segments, not packets: `SegsOut` / `SegsIn` count every TCP segment,
  pure ACKs included. `DataBytes*` include retransmitted data.

`network_connections` keeps the latest MEASURED sample per connection (an
out-of-order or unmeasured event never erases it).

## Network behaviour analytics

Opt-in manager job (`NETWORK_UEBA_JOB_ENABLED=true`, see `.env.example`;
lease `network_ueba`). Each run processes the last `NETWORK_UEBA_CATCHUP_DAYS`
(2) completed UTC days:

1. `network_rollup_day(day)` -- one value per subject and metric. Subjects:
   each device, and each **person** (process user normalized like UEBA:
   trimmed, lower-cased `domain\user`; SYSTEM, LOCAL / NETWORK SERVICE,
   `NT AUTHORITY\*`, `NT SERVICE\*`, `WINDOW MANAGER\*`, `FONT DRIVER HOST\*`,
   `IIS APPPOOL\*`, `NT VIRTUAL MACHINE\*` are the machine, not a person).
   Metrics: `bytes_sent`, `bytes_received` (public destinations, sum of
   measured deltas; **null** when nothing was measured that day),
   `outbound_share` (sent / (sent + received), from 1 MiB),
   `connections` (new outbound, not pre-existing), `distinct_destinations`,
   `new_destinations` (never seen before by that subject), `distinct_processes`,
   `failed_connections` (closed without ever establishing), `alerts`.
2. `network_baseline_inputs(day)` -- mean and sample standard deviation of
   the last 30 **observed** values (within 90 days). A day without activity
   has no row and is not a zero; fewer than 10 values: `insufficient`.
3. The existing UEBA `analyzeBehavior()` -> `detectAnomaly()` score the day
   (same thresholds). A flagged day is **counted** only for an increase
   (except `outbound_share`, both ways) and above the metric's floor
   (bytes_sent 50 MiB, bytes_received 500 MiB, connections 50, destinations
   10, new destinations 5, processes 5, failed 20, alerts 1).
   `network_anomalies` stores flagged days with the explanation ("900 MiB on
   2026-11-20, usual 40 MiB ± 5 MiB over 20 observed days, z 172") and
   evidence (top processes and destinations by bytes / connections).
4. A person's counted anomaly (and NORMAL days, so episodes can recover) on
   `bytes_sent`, `outbound_share`, `connections`, `distinct_destinations`,
   `new_destinations`, `failed_connections` goes through the existing
   `processAnomaly()` as activity `network:<metric>`. The risk score groups
   activity types by the text before ':' into capped families, so all network
   evidence is ONE family (`network`) -- the formula is unchanged.
   `bytes_received`, `distinct_processes` and `alerts` are never forwarded.
5. A device anomaly at ANOMALOUS raises one incident per device, metric and
   day ("behavioural indicator, not proof of compromise"). Nothing is blocked.

Network events are deliberately **not** copied into `ueba_events`: their
volume would swamp the existing per-user activity baselines.

Retention: aggregates, baselines, anomalies and destination history are kept
at least 120 days (`prune_network_data`), raw events per `retention_days`.
Keep `NETWORK_UEBA_CATCHUP_DAYS` below `retention_days`; events uploaded more
than the catch-up window late are not in the roll-up.

Console: Network Monitoring -> Behaviour (admin / auditor / super_admin;
`GET /api/network-anomalies`, `GET /api/network-baselines`). Event /
connection lists gained `user`, `app_protocol`, `flow_status`,
`min_bytes_sent` filters and volume columns.

## Deployment order (0057)

1. Apply migration `0057_network_intelligence.sql`.
2. Deploy the manager (accepts schema 1 and 2).
3. Then update agents. An older manager refuses schema-2 events with 400 and
   the agent's flush halves and finally drops a batch it can never upload,
   and it refuses the new health fields -- so agents must not go first.
4. Optionally enable `NETWORK_UEBA_JOB_ENABLED` (and the UEBA risk job, to
   see network evidence in risk scores).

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
* Static (non-privileged) checks of the ETW path: the provider manifests
  (event ids, field names and types, keyword masks 0x10 / 0x20), TraceEvent
  3.1.13's dynamic parser chaining the registered-manifest parser, and the
  Release publish containing TraceEvent.
* ETW lifecycle, deterministic (the real `WindowsNetworkEtwSource` with fake
  sessions): a session that fails before `Start()` returns ends `failed`,
  never overwritten by `running` (and the test fails on the old ordering);
  a replaced or stopped session's thread cannot change the current status;
  30 minutes of sessions that die right after starting give exactly 6
  restarts at 0, 60, 180, 420, 900, 1500 s, `collector_restarts` = 7 and
  `events_lost` summed over every session; only a session up 5 min resets
  the backoff.
* Live, elevated, on the installed LocalSystem service (Windows 10 19045,
  hosted Supabase through a local manager), 2026-10-14:
  * In-place upgrade with `install.ps1` (no arguments): authorized stop,
    binaries replaced, service definition kept, sanctioned start; 0
    `[TAMPER]` log lines and no `tamper_attempt` alert. The first attempt
    failed at `sc.exe config` (Windows PowerShell 5.1 mangles the quoted
    `binPath=`, error 1639); its rollback path restarted the agent cleanly
    with recovery restored and no markers left. Fixed with
    `Win32_Service.Change`.
  * `Verify-NetworkMonitoring.ps1`: Status, Check 11/11 (ETW rows for the
    test process, ETW ports equal the real ports -- calibration settled on
    `host` order, i.e. the parser's swap is right --, 10/10 short-lived
    connections from ETW, ETW close events, UDP without a peer, DNS-Client
    answers for example.com / .org / .net, both ETW sources `running` with
    0 events lost), EtwRecovery (restarted in ~10 s), Restart (markers
    consumed, recovery back on, 0 `[TAMPER]` lines, exactly one session).
  * Found live and fixed: an ETW record processed after the poll that first
    saw a connection moved `last_seen_at` before `first_seen_at`; the
    manager refused the batch and the agent resent it forever (queue stuck,
    health still fine). Fixed in the tracker and the event builder, and a
    refused batch is now split in halves so only the refused events are
    dropped and counted (regression tests for both). The first version
    (one request per event) was live-verified to unblock the queue but was
    too slow (about 1.5 events/s); the halving version is unit-tested only:
    it was not deployed because the last elevation prompt was declined.
* Not verified live: the halving flush on the installed service; domain
  attribution of a connection.

## Deployment state (2026-10-13)

* Hosted Supabase: read-only probes show migrations 0037-0043 present
  (0043: `policies.network_config`, `network_events`, `network_connections`,
  `network_health`, `prune_network_data` with its 1-365 guard); anon is
  refused on the three network tables. Constraint / trigger definitions were
  not compared object by object (no direct database connection).
* Migration review 0038-0043: additive; constraint lists are restated as
  supersets; legacy rows are exempted where new checks apply; the only
  `DELETE`s are inside `prune_network_data`, which runs only when called.
* The manager API must be redeployed from this commit for agents to upload
  network events (routes `/api/agents/network-events`, `/network-health` and
  the console read routes).

**0057 is not applied to hosted Supabase** (2026-12-11): this work was
verified locally only (PGlite with every migration). See the completion
report for the tests run and the real-device checks still needed.
