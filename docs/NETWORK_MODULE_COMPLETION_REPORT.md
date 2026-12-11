# Network Module Completion Report

Date: 2026-12-11. Branch `main` at `2b5327b` (= origin/main), work **uncommitted**
in the working tree. Design: `docs/NETWORK_MODULE_COMPLETION_PLAN.md`. Operator
documentation: `docs/network-monitoring.md`.

Nothing was committed, pushed, deployed or applied to hosted Supabase. No
production policy or data was touched. The agent service was not installed,
restarted or elevated on this machine. `.kilo/`, `pii_watcher.diff`, the stash
and the other worktrees were not touched.

## 1. The 15 areas

| # | Area | Before | Now | Evidence / caveat |
|---|---|---|---|---|
| 1 | Network traffic monitoring | Metadata only | **Done**: metadata plus per-connection TCP volume | Volume needs LocalSystem; real counters not yet verified (see section 6). |
| 2 | Connection tracking | Done | Done, plus `established_seen` on close and latest measured volume on `network_connections` | |
| 3 | Source IP detection | Done | Done | |
| 4 | Destination IP detection | Done | Done | |
| 5 | Destination port detection | Done | Done | |
| 6 | Protocol detection | Transport only | **Done as inference**: `app_protocol` from the port (`port_inferred`, confidence low / medium, never "observed") | A service on a non-standard port is `unknown` or mislabelled. |
| 7 | DNS monitoring | Done | Done | Windows resolver only; DoH / DoT inside apps is invisible. |
| 8 | Domain detection | One name per IP, no evidence | **Done**: up to 4 candidate names per address, basis (same / other process), confidence (high / medium / low; low = shared / CDN address), candidate count, observed_at, 10-minute expiry | Needs DNS ETW (LocalSystem). |
| 9 | HTTP/HTTPS metadata | Nothing | **Partial, by design**: host evidence = DNS-attributed domain + port-inferred protocol; `tls_status = not_collected` | Windows has no non-invasive source for URL, method, SNI, TLS version or certificate. Getting them would need packet capture, TLS interception or browser instrumentation, which the brief forbids. |
| 10 | Network flow generation | None | **Done**: `connection_flow` events, cumulative + delta bytes and segments, coverage, counted_since, resets, last sample on close | TCP only (UDP has no per-socket counters). Segments, not packets. |
| 11 | Suspicious connection detection | Done | Done, plus 5 volume rules | |
| 12 | Malicious domain detection | Done (threat intel reuse) | Done (unchanged) | |
| 13 | Network anomaly detection | Rules only | **Done**: per-device and per-person daily baselines over observed days, UEBA statistics, floors, direction, explanations, evidence, device incidents, UEBA forwarding | Opt-in job; needs >= 10 observed days per subject before anything is scored. |
| 14 | Network event logging | Done | Done (schema 2, v1 still accepted) | |
| 15 | Network risk scoring | Done | Done, plus volume factors; a person's network anomalies feed the UEBA risk as the `network` family | UEBA risk formula unchanged. |

## 2. What was changed

### Agent (.NET 8)
- `agent/Services/NetworkFlowStats.cs` (new):
  - `ITcpFlowCounterSource`;
  - `WindowsTcpEStats` (P/Invoke for `SetPerTcpConnectionEStats`, `SetPerTcp6ConnectionEStats`, `GetPerTcpConnectionEStats` and `GetPerTcp6ConnectionEStats` with `TcpConnectionEstatsData`; builds `MIB_TCPROW` / `MIB_TCP6ROW`, with ports in network order; IPv4-mapped peers use the v6 table);
  - `NetworkFlowSampler` (bounded enable, per-poll read, 10-minute back-off after access denied, reference / delta / reset / carry accounting, delivered-only reference moves);
  - `FlowState`, `NetworkFlowReport`.
- `agent/Services/NetworkMonitoring.cs`:
  - settings for the new keys;
  - event type `connection_flow` and source `tcp_estats`;
  - five volume rules;
  - `TrackedConnection.Baseline`, `.Flow` and `.Domain`;
  - multi-candidate DNS attribution (`AttributionFor`);
  - `NetworkProtocolClassifier`;
  - event builder at schema version 2.
- `agent/Services/NetworkMonitor.cs`: flow sampling each poll, periodic flow events, reference moved only after enqueue, flow health, disable on policy off. `PollAsync` was made `internal` for tests.
- `agent/Services/NetworkConnectionTable.cs`: `ProcessInfo.User` and `UserStatus` (process token → SID → account, cached).
- `agent/Models/NetworkModels.cs`: v2 event fields; health `flow_statistics` and `flows_measured`.
- `agent/Models/PolicyModels.cs`: new `NetworkConfig` keys.
- `agent/Program.cs`: registers `ITcpFlowCounterSource` → `WindowsTcpEStats`.
- `EndpointDlp.Agent.Tests/NetworkIntelligenceTests.cs` (new, 23 tests). It also writes the agent fixture on request (`AEGIS_WRITE_NETWORK_FIXTURE`).

### Manager
- `manager/supabase/migrations/0057_network_intelligence.sql` (new, additive). The latest migration before it was 0056. It contains:
  - **`network_events`**: v2 columns; checks `v2_values`, `v1_shape` (v1 ⇒ all new fields null), `flow_shape`, `evidence_shape`; extended event / source type lists and `tcp_shape`; indexes.
  - **Detections and config**: `network_detections_are_valid` (with the volume rules); `network_config_is_valid` (with the new keys) plus the helper `network_int_between`.
  - **`network_connections`**: volume, protocol and user columns, and the replaced trigger (latest measured sample wins).
  - **`network_health`**: `flows_measured`.
  - **New tables**: `network_destination_history`, `network_daily_metrics`, `network_baselines`, `network_anomalies`. RLS is on, with the UEBA read rule from 0047: `current_user_role() in ('admin', 'auditor', 'super_admin') and session_meets_role_requirements()` (admin and super_admin need MFA; `read_only` reads nothing). anon is revoked.
  - **New functions**: `network_user_subject`, `network_rollup_day`, `network_baseline_inputs`, `network_day_evidence`, `network_save_results`, `network_mark_forwarded`, `network_raise_anomaly_incident`. Execute is revoked from public, anon and authenticated.
  - **`prune_network_data`**: extended so aggregates are kept for at least 120 days.
- `server/src/lib/networkMonitoring.js`: v2 validation that mirrors the table checks, new config keys (same ranges as the agent), optional flow health, and row mapping.
- `server/src/lib/network/networkUeba.js` (new): the roll-up → baseline → `analyzeBehavior` / `detectAnomaly` → floors and direction → `network_anomalies` → `processAnomaly` (`network:<metric>`) → device incidents. It also includes the opt-in scheduler with lease `network_ueba`.
- `server/src/index.js`: starts the job (opt-in) and stops it gracefully.
- `server/.env.example`: documents the `NETWORK_UEBA_*` settings.
- `server/src/routes/networkMonitoring.js`:
  - new filters `app_protocol`, `user`, `flow_status` and `min_bytes_sent`;
  - `GET /api/network-anomalies` and `GET /api/network-baselines`, restricted to admin, auditor and super_admin (the UEBA guard).
- Tests:
  - `server/test/networkIntelligence.test.js` (new, 22 tests, including the role checks on the four analytics tables);
  - `server/test/networkConfigForm.test.js` (+1 test);
  - `server/test/networkMonitoring.test.js`: three assertions changed. The rule-list check now reads 0057, where the list is restated. A v1 event with `bytes_sent` is still refused, now as "needs schema_version 2". The `schema_version` case now uses 3, because 2 is now valid. A URL field case was added.
  - `server/test/fixtures/network-agent-v2-events.json` (new; generated by the agent test).
- Frontend:
  - `lib/networkConfig.js`: new keys, rule labels, `formatBytes`, and a privacy notice.
  - `lib/api.js`: `fetchNetworkAnomalies` and `fetchNetworkBaselines`.
  - `components/NetworkSecuritySettings.jsx`: the volume toggle and thresholds.
  - `components/NetworkMonitoringPage.jsx`: user, protocol and volume columns and details; new filters; a flow-health column; and a **Behaviour** tab.

### Windows APIs used (all non-invasive)
- `GetExtendedTcpTable` / `GetExtendedUdpTable`: already used before this work.
- `SetPerTcp[6]ConnectionEStats` / `GetPerTcp[6]ConnectionEStats` (`TcpConnectionEstatsData`, ROD v0).
- `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, `OpenProcessToken(TOKEN_QUERY)`, `GetTokenInformation(TokenUser)`, `SecurityIdentifier.Translate`.
- ETW Kernel-Network / DNS-Client: unchanged.

There is no packet capture, no WFP callout, no NDIS filter, no TLS interception, no certificate installation, no proxy, no browser hooks and no firewall changes.

## 3. Tests executed (exact results)

All runs were serial on this machine (not elevated: `net session` fails).

| Suite | Result |
|---|---|
| Agent `~Network` **before** changes | 52 / 52 passed |
| Agent `~NetworkIntelligenceTests\|~NetworkFlowWindowsTests` (new) | 23 / 23 passed |
| Agent `~Network` (old + new) | 75 / 75 passed |
| Agent `~Network\|~Policy` | 167 / 167 passed |
| Agent full suite **except** `SessionHelperIpcTests` | 1475 / 1475 passed |
| Server `networkMonitoring` + `networkConfigForm` + `networkIntelligence` | 36 / 36 passed |
| Server `networkIntelligence.test.js` alone | 20 / 20 passed (before the RLS fix) |
| Server `networkIntelligence.test.js` after the RLS fix (2 role tests added) | 22 / 22 passed |
| Server `networkMonitoring` + `networkConfigForm` after the RLS fix | 16 / 16 passed |
| Server `routeGuards` | 3 / 3 |
| Server `agents` | 9 / 9 |
| Server `uebaPipelineSchema` | 17 / 17 |
| Server `uebaRiskSchema` | 12 / 12 |
| Server `uebaRiskPipeline` | 21 / 21 |
| Server `uebaIntegration` | 18 / 18 |
| Server `uebaDetectionJob` | 30 / 30 |
| Server `uebaContract` | 28 / 28 |
| Frontend `npm run lint` | 0 errors; 1 warning (`src/hooks/useAuth.jsx`, already there before this work) |
| Frontend `npm run build` | built |
| All migrations 0001–0057 on PGlite | applied |

Real Windows checks inside the agent tests:
- **EStats on a loopback connection the test opens**: the honest non-elevated path. `Enable` returned `access_denied`, and the test accepts exactly `ok` or `access_denied`. The elevated assertion (the counters cover the 64 KiB sent) **did not run**.
- **Token lookup**: resolved this test process's own account (passed).

A bug was found and fixed during testing. The SQL `LIKE 'nt authority\%'` treated the backslash as an escape character, so `NT AUTHORITY\SYSTEM` was being counted as a person. It now uses `starts_with`, and a test covers it.

## 4. Not run, and why
- **Elevated agent tests and the real EStats counters.** They need an administrator / LocalSystem session, which the brief says to ask for first.
- **`SessionHelperIpcTests`.** It starts the session helper process in the user session, which falls under "no disruptive live tests".
- **The full server suite.** The machine has limited memory; only the network suites and the related UEBA, route and ingest suites were run.
- **A real Postgres or local Supabase run.** Only PGlite was used; the health upsert route path is not covered by the PGlite shim, so the mapped row was inserted directly.
- **Rendering the new console views in a browser.** No live UI test was run; lint and build only.
- **Hosted Supabase.** Nothing was applied to hosted Supabase and nothing was read from it.

## 5. Limitations
- Volume exists only with LocalSystem; non-elevated agents report `access_denied` and produce no volume rules or volume baselines.
- Bytes are counted only from the moment collection is enabled for a connection:
  - for a new connection, from the first poll that sees it;
  - after an agent restart, the first sample is used as the reference;
  - bytes sent after the last sample of a connection that then closes are lost.
- At most `flow_max_connections` connections (default 512) are measured at once.
- There are no UDP or QUIC byte counts.
- The application protocol is a port guess. HTTP and HTTPS contents, URLs, SNI and TLS details are not collected, by design.
- Domain attribution needs DNS ETW. A CDN or shared address is marked low confidence.
- Behaviour analytics:
  - are UTC-day based;
  - need 10 observed days per subject;
  - include late uploads only within the catch-up window (default 2 days).
- The baseline-input function returns every subject of a day in one JSON value. That is fine for hundreds of devices; batching would be needed for many thousands.
- UEBA persistence:
  - network anomalies are daily, so the default persistence rules (24 h window, 3 anomalies) cannot reach PERSISTENT, as for other daily UEBA metrics;
  - risk scoring still counts each flagged anomaly;
  - per-activity persistence settings would be needed for episodes.
- Deployment order matters. Apply 0057 and deploy the manager **before** agents: an older manager refuses schema-2 events and the new health fields with 400.

## 6. Privacy and performance
- **Privacy**:
  - no payloads, URLs, query strings, fragments, cookies, headers, bodies or credentials; unknown fields are refused by both the API and the table;
  - the process user is needed to attribute behaviour to a person, and service accounts are excluded from person subjects;
  - behaviour analytics (the four tables `network_daily_metrics`, `network_baselines`, `network_anomalies`, `network_destination_history`) are readable only by admin, auditor and super_admin, through both the API and direct database reads (RLS); admin and super_admin need MFA, and `read_only` cannot read them. A test checks this per table and role on PGlite; it has not been checked on a real Supabase project;
  - `process_user` (the Windows account name) on `network_events` and `network_connections` is readable by every signed-in role, like the rest of the network events.
- **Performance**:
  - one enable per connection, then one read per measured connection per poll (bounded);
  - after an access denial, enabling is retried at most every 10 minutes;
  - analyzer state is bounded (10,000 keys) with 60-minute windows;
  - the daily roll-up and baselines run in SQL;
  - the per-read cost of EStats on a busy host was **not measured**, because that needs elevation.

## 7. Real-device validation still needed (isolated test machine, elevated agent)
1. Install the agent as LocalSystem on an isolated VM and enable `monitor_network` with defaults.
2. Upload a known amount, for example 200 MB to a test server. Then check:
   - `connection_flow` deltas sum to about the bytes sent;
   - `NET-LARGE-UPLOAD` fires once;
   - the closed event carries `last_sample`.
3. IPv6 and dual-stack: confirm EStats reads for v6 and IPv4-mapped connections.
4. Restart the agent mid-transfer: the first sample is `partial` with delta 0, and nothing is double counted.
5. Use more than 512 concurrent connections: they are reported as `not_collected` and the agent stays stable. Measure the per-poll CPU cost.
6. Confirm the process user for a standard user, an elevated process and a service.
7. DNS evidence: check same-process, other-process and CDN (multi-name) cases.
8. Behaviour job: with at least 10 days of history on a test manager, enable `NETWORK_UEBA_JOB_ENABLED`, then check:
   - the anomalies and their explanations;
   - one incident per device anomaly;
   - `network:<metric>` appears in UEBA risk.
9. Non-elevated run: health shows `access_denied` for volume, and no numbers are invented.

**Readiness:** ready for isolated real-world validation on a test VM with an elevated agent, a local or test manager and migration 0057 applied there. It is not yet validated for production; all nine checks above (1–9) are still outstanding.
