# Final database and migration audit

Audited 2026-12-25. The hosted database was only read. **No migration was applied to it.**

## Verdict

- The set is complete: 90 files, `0001` to `0091`. Number 0021 was never used.
- All 90 applied cleanly, in order, to an empty PostgreSQL 16.16 today.
- The hosted database has everything up to 0090. **Only `0091_linux_endpoints.sql` is missing.**
- 0091 is needed before a Linux agent can be shown properly. Without it the manager still works, and Linux computers appear without platform details.

## Fixed: two migrations numbered 0069

Local work and `origin/main` both had a 0069. Git does not report this, because the file names differ.
The Linux one was not on the hosted database, so it was renamed to 0091. Its content did not change.
If `0069_linux_endpoints.sql` was applied to any other database, nothing needs undoing: 0091 only adds nullable columns and widens three checks.

## Order for a clean environment

Run every file in `manager/supabase/migrations/` in file-name order, 0001 to 0091, one at a time. Then:

1. Sign up once in the console.
2. In the Supabase SQL editor: `update public.profiles set role = 'super_admin' where email = '<your address>';`
3. Enrol a second factor. Admin roles are refused without it.

For the existing hosted database, run only `0091_linux_endpoints.sql`.

## Checks on the real PostgreSQL

| Check | Result |
|---|---|
| Tables | 83, **all with row-level security on** |
| Access rules, foreign keys, indexes, triggers | 74, 102, 332, 35 |
| Anonymous reads on 12 sensitive tables | Returned nothing |
| Browser user writing to a protected table | Refused |
| Editing or deleting an audit entry | Refused; the hash chain still verified |
| Sending the same event twice | Stored once |
| Foreign keys without their own index | 40. This matters only for large deletes; not changed |

## How the hosted status was checked

The tables, columns and functions each migration creates were compared with the hosted schema.

- **Present**: every table, column and function it creates exists.
- **Cannot be checked**: it only changes constraints or access rules, which that view does not show. For these eight, rely on your own record of applying them.
- "Present" does not prove that later changes to a function's body or a constraint were applied.

## Inventory

Test cover: the server tests load the whole migration folder into PGlite, and all files ran on PostgreSQL 16 today. That holds for every row.
**Required for the demo:** all of 0001 to 0090. 0091 only for the Linux part.
"Needs" lists the migrations that created the tables this one uses.

| Migration | Purpose | Adds | Needs | Hosted |
|---|---|---|---|---|
| 0001 `init` | Endpoints and their secrets | `endpoints`, `endpoint_secrets`; 1 function | - | Present |
| 0002 `endpoint_management` | Rename, remove and group endpoints | 1 column; 1 function | 0001 | Present |
| 0003 `logged_in_user` | Signed-in user of an endpoint | 1 column; 1 function | 0001 | Present |
| 0004 `enrollment_and_groups` | Enrollment codes, groups, display names | `enrollment_codes`, `endpoint_groups`; 2 columns; 1 function | 0001 | Present |
| 0005 `user_management` | Profiles, roles, login history | `profiles`, `login_history`; 2 functions | 0001, 0004 | Present |
| 0006 `policies` | Policies and agent acknowledgements | `policies`, `policy_acknowledgments` | 0001, 0005 | Present |
| 0007 `file_activity` | File events | `file_events` | 0001 | Present |
| 0008 `file_copy_policy` | File copy policy and exceptions | 2 columns | 0004, 0006 | Present |
| 0009 `printing_policy` | Printing policy type | constraints, access rules or triggers only | 0006 | Cannot be checked |
| 0010 `browser_upload_events` | Browser upload events | `browser_upload_events` | 0001 | Present |
| 0011 `browser_upload_corroboration` | Destination domain check for uploads | 1 column | 0010 | Present |
| 0012 `print_events` | Print events | `print_events` | 0001 | Present |
| 0013 `incidents_and_alerts` | Incidents and alerts, created by triggers | `incidents`, `alerts`; 2 functions | 0001, 0005, 0006, 0010, 0012 | Present |
| 0014 `close_anon_read_gap` | Closes anonymous read access | constraints, access rules or triggers only | 0001, 0004, 0005, 0006, 0007 and 3 more | Cannot be checked |
| 0015 `agent_health_and_commands` | Agent health and remote commands | `endpoint_health`, `remote_commands` | 0001, 0005 | Present |
| 0016 `agent_updates` | Agent builds and update status | `agent_builds`, `agent_update_status` | 0001, 0005 | Present |
| 0017 `notifications` | Notification channels and rules | `notification_channels`, `notification_rules` | 0005 | Present |
| 0018 `audit_logs` | Audit log | `audit_logs` | 0005 | Present |
| 0019 `self_protection` | Uninstall tokens, tamper alerts | `uninstall_tokens` | 0001, 0005, 0013 | Present |
| 0020 `fix_anon_privileges` | Removes anonymous table privileges | constraints, access rules or triggers only | 0015, 0016, 0017, 0018, 0019 | Cannot be checked |
| 0022 `pii_discovery` | PII discovery events and policy | `pii_scan_events`; 1 column; 1 function | 0001, 0006, 0013 | Present |
| 0023 `file_event_user_and_old_path` | User and old path on file events | 2 columns | 0007 | Present |
| 0024 `restore_phishing_constraint_values` | Restores phishing values lost in 0022 | constraints, access rules or triggers only | 0006, 0013 | Cannot be checked |
| 0025 `phishing_url_detection` | Phishing URL events and policy | `phishing_url_events`; 1 function | 0001, 0006, 0013 | Present |
| 0026 `file_event_hash` | File hash | 1 column | 0007 | Present |
| 0027 `file_event_copy_detection` | Copy detection | 1 column | 0007 | Present |
| 0028 `file_event_move_detection` | Move detection | 1 column | 0007 | Present |
| 0029 `file_event_detected_type` | File type from content | 1 column | 0007 | Present |
| 0030 `pii_scan_content_source` | Where PII was found (content or metadata) | 1 column | 0022 | Present |
| 0031 `clipboard_and_screen_text_events` | Clipboard and screen text events | `clipboard_events`, `screen_text_events`; 3 functions | 0001, 0006, 0013 | Present |
| 0032 `file_event_move_ordering_and_hash_reason` | Move detection fix, hash failure reason | 2 columns; 2 functions | 0007 | Present |
| 0033 `file_classifications_and_scan_trigger` | File classification, on-demand scan | `file_classifications`; 1 column | 0001, 0006, 0022 | Present |
| 0034 `pii_detector_expansion` | Full PII detector set | 1 column | 0006, 0022, 0031 | Present |
| 0035 `phishing_scoring` | Phishing scoring and evidence | 10 columns; 3 functions | 0006, 0013, 0025, 0031 | Present |
| 0036 `email_phishing` | Email phishing | 8 columns; 2 functions | 0006, 0013, 0025 | Present |
| 0037 `clipboard_security` | Clipboard security decisions | 14 columns; 6 functions | 0006, 0013, 0031 | Present |
| 0038 `print_security` | Print security decisions | 32 columns; 7 functions | 0006, 0012, 0013 | Present |
| 0039 `usb_security` | USB inventory and events | `usb_device_events`, `usb_devices`; 1 column; 3 functions | 0001, 0006, 0013 | Present |
| 0040 `bluetooth_security` | Bluetooth inventory and events | `bluetooth_device_events`, `bluetooth_devices`; 1 column; 3 functions | 0001, 0006, 0013 | Present |
| 0041 `browser_upload_security` | Browser upload evidence and risk | 51 columns; 3 functions | 0006, 0010, 0013 | Present |
| 0042 `browser_upload_enforcement` | Browser extension enforcement | `browser_extension_status`; 24 columns; 3 functions | 0001, 0006, 0010, 0013 | Present |
| 0043 `network_monitoring` | Network monitoring | `network_events`, `network_connections`, `network_health`; 1 column; 5 functions | 0001, 0006, 0013 | Present |
| 0044 `ueba_foundation` | UEBA events and sync | `ueba_events`, `ueba_sync_state`; 5 functions | 0007, 0010, 0012, 0022, 0025, 0031 | Present |
| 0045 `ueba_baselines` | User baselines | `ueba_user_baselines`, `ueba_baseline_stats`; 4 functions | 0044 | Present |
| 0046 `ueba_specialized_baselines` | Working hours, liveness, specialised baselines | `ueba_endpoint_liveness`, `ueba_working_hours`, `ueba_baseline_modules`; 10 functions | 0001, 0007, 0010, 0012, 0018 and 5 more | Present |
| 0047 `ueba_anomaly_results` | Anomaly results | `ueba_anomaly_results` | - | Present |
| 0048 `ueba_persistent_anomalies` | Persistent anomalies | `ueba_persistent_anomalies`, `ueba_persistent_anomaly_members`; 1 function | 0047 | Present |
| 0049 `ueba_daily_observation` | Daily observations | 2 functions | 0044, 0046 | Present |
| 0050 `ueba_detection_access` | Read access to detection tables by role | constraints, access rules or triggers only | 0047, 0048 | Cannot be checked |
| 0051 `ueba_job_lock` | Lock for background jobs | `ueba_job_locks`; 3 functions | - | Present |
| 0052 `ueba_user_risk_scores` | User risk scores | `ueba_user_risk_scores`, `ueba_user_risk_state`; 2 functions | 0047, 0048 | Present |
| 0053 `ueba_behavioural_alerts` | Behavioural alerts | `ueba_behavioral_alerts`, `ueba_behavioral_alert_occurrences`; 4 functions | 0005, 0013, 0017, 0018, 0047 and 2 more | Present |
| 0054 `ueba_risk_escalation` | Behavioural risk escalation | `ueba_risk_escalations`; 1 column; 2 functions | 0047, 0048, 0052, 0053 | Present |
| 0055 `ueba_risk_pipeline` | Risk pipeline and read functions | `ueba_risk_pipeline_progress`; 11 functions | 0047, 0048, 0052, 0053, 0054 | Present |
| 0056 `screenshot_security` | Screenshot events and policy | `screenshot_events`; 1 column; 2 functions | 0001, 0006, 0013 | Present |
| 0057 `network_intelligence` | Network baselines and anomalies | `network_destination_history`, `network_daily_metrics`, `network_baselines`, `network_anomalies`; 38 columns; 11 functions | 0001, 0013, 0043 | Present |
| 0058 `user_activity_monitoring` | User activity events and sessions | `user_activity_events`, `user_sessions`; 11 columns; 5 functions | 0001, 0006, 0007, 0010, 0012 and 5 more | Present |
| 0059 `policy_versioning` | Policy versions, rollback, hashing | `policy_versions`; 4 columns; 3 functions | 0006 | Present |
| 0060 `policy_decision_provenance` | Which policy version decided an event | 9 columns; 1 function | 0012, 0039, 0040 | Present |
| 0061 `enforcement_engine` | Enforcement results and command history | `enforcement_results`, `remote_command_events`; 12 columns; 1 function | 0001, 0005, 0015 | Present |
| 0062 `event_risk_scores` | Event risk scores | `event_risk_scores` | 0001 | Present |
| 0063 `event_risk_attribution` | User and activity on event risk | 3 columns | 0062 | Present |
| 0064 `risk_settings` | Versioned risk settings | `risk_settings_versions` | - | Present |
| 0065 `session_risk_attribution` | Session risk | 2 columns | 0062, 0064 | Present |
| 0066 `risk_entity_escalations` | User and device escalations | `risk_entity_escalations`, `risk_entity_escalation_events`; 2 functions | - | Present |
| 0067 `webcam_security` | Webcam events and policy | `webcam_events`; 1 column; 5 functions | 0001, 0006, 0013, 0059, 0062 | Present |
| 0068 `risk_escalation_suppression` | Quiet period after resolving an escalation | 1 function | 0066 | Present |
| 0069 `risk_score_history` | Risk score history | `risk_score_history`; 1 function | - | Present |
| 0070 `risk_auto_enforcement` | Automatic enforcement at a risk limit | `risk_auto_enforcements` | 0001, 0015 | Present |
| 0071 `webcam_blackout_mode` | Webcam blackout mode | 1 column; 1 function | 0006, 0013, 0067 | Present |
| 0072 `bluetooth_spoof_detection` | Bluetooth spoof check | 1 function | 0040 | Present |
| 0073 `audit_log_tamper_resistance` | Tamper-resistant audit log | 3 columns; 2 functions | 0018 | Present |
| 0074 `email_dlp` | Outbound email DLP | `email_dlp_events`; 1 column; 4 functions | 0001, 0006, 0013, 0059 | Present |
| 0075 `canonical_security_events` | Central security event store | `canonical_security_events`, `canonical_event_rejections`; 3 functions | 0001, 0007, 0010, 0012, 0022 and 8 more | Present |
| 0076 `canonical_sync` | Sync into the central store | `canonical_sync_state`; 1 column; 6 functions | 0007, 0010, 0012, 0022, 0025 and 8 more | Present |
| 0077 `canonical_enrichment` | Enrichment, device context | `endpoint_asset_context`, `canonical_event_enrichments`; 1 function | 0001, 0004, 0025, 0058, 0075 | Present |
| 0078 `canonical_classification` | Classification and severity | `canonical_event_classifications`; 3 functions | 0075, 0077 | Present |
| 0079 `canonical_correlation` | Correlation | `canonical_correlation_groups`, `canonical_correlation_evidence`, `canonical_correlation_state`; 8 functions | 0001, 0075, 0077, 0078 | Present |
| 0080 `canonical_incidents` | Correlated incidents | `canonical_incident_links`, `canonical_incident_groups`, `canonical_incident_history`; 2 functions | 0013, 0075, 0079 | Present |
| 0081 `canonical_ueba_context` | Links to UEBA | `canonical_ueba_links`; 4 functions | 0001, 0013, 0044, 0052, 0075 and 4 more | Present |
| 0082 `canonical_soc_views` | Read functions for Security Intelligence | 7 functions | 0001, 0013, 0044, 0052, 0075 and 6 more | Present |
| 0083 `email_dlp_webmail` | Gmail blocking | 1 column | 0006, 0013, 0074 | Present |
| 0084 `canonical_service_role_grants` | Manager access to the central tables | constraints, access rules or triggers only | 0075, 0076, 0077, 0078, 0079 and 2 more | Cannot be checked |
| 0085 `canonical_webcam_source` | Webcam as a central source | 2 functions | 0007, 0010, 0012, 0022, 0025 and 11 more | Present |
| 0086 `canonical_performance` | Faster central queries | `canonical_stage_cursors`; 7 functions | 0001, 0004, 0013, 0025, 0044 and 7 more | Present |
| 0087 `usb_legacy_block_incidents` | Incident for each blocked USB drive | 1 function | 0006, 0013 | Present |
| 0088 `audit_device_context` | Audit action for device context | constraints, access rules or triggers only | 0018 | Cannot be checked |
| 0089 `phishing_suspicious_level` | Phishing "suspicious" level | constraints, access rules or triggers only | 0006, 0013, 0025 | Cannot be checked |
| 0090 `canonical_email_dlp_source` | Email DLP as a central source | 4 columns; 2 functions | 0007, 0010, 0012, 0022, 0025 and 12 more | Present |
| 0091 `linux_endpoints` | Linux platform, capabilities, unsupported policies | 6 columns | 0001, 0039, 0040, 0058 | **Not applied** |
