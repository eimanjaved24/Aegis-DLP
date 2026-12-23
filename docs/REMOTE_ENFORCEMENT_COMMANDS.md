# Remote Enforcement Commands

Authorised, single-endpoint enforcement commands from the console. They
extend the existing `remote_commands` queue; the original admin commands
(`restart_agent`, `refresh_policy`, `collect_logs`, `force_scan`, …) and their
behaviour are unchanged.

## Commands

| Command | Parameters | Confirmation (`confirm_target`) | Agent target |
|---|---|---|---|
| `quarantine_file` | `path` (absolute, local, no `..`), `dry_run`? | the path | file |
| `restore_quarantined_file` | `quarantine_id` | — | quarantine_item |
| `kill_process` | `pid`, `image_path` (required), `start_time`?, `dry_run`? | `pid:image_path` | process |
| `disable_device` | `device_family = usb`, `instance_id` | the instance id | usb_device_node |
| `enable_device` | `device_family = usb`, `instance_id` | — | usb_device_node (only if a remote command disabled it) |
| `notify_user` | `title`, `message`, `severity`?, `session_id`? | — | user_session |

Not offered: endpoint isolation (see `ENDPOINT_ISOLATION_DESIGN.md`), remote
Bluetooth control, bulk or scheduled commands.

## Authorisation and integrity

| Requirement | Where |
|---|---|
| Role admin / super_admin | `requireRole` on `POST /api/endpoints/:id/commands` |
| MFA (aal2) | `requireRole` |
| One endpoint, must exist and have enrolled credentials | route |
| Target validation | `lib/enforcement.js` `validateEnforcementCommand` (manager) and `RemoteEnforcementCommands.ToRequest` + adapters (agent) |
| Confirmation for destructive commands | `confirm_target` must repeat the target → `428 confirmation_required` otherwise |
| Expiry | default 15 min, max 24 h (whole seconds); expired pending commands are marked `expired` and not delivered; the agent re-checks |
| Idempotency | optional `idempotency_key`, unique per endpoint; the same request returns the same command, a different one → 409 |
| Integrity | `integrity_mac = HMAC-SHA256(key = hex SHA-256(agent API token), canonical)`; the manager computes it from `endpoint_secrets.api_token_hash`; the agent verifies with its own token |
| Endpoint binding | the canonical string contains the endpoint id; the agent compares it with its own |
| Replay | the agent's persisted `RemoteCommandLedger` marks a command before executing it; a repeat → `replayed` |
| Audit | `remote_command_events` (trigger-written, append-only): creation with actor, every status change |
| Reason | optional free text stored on the command |

Canonical string (UTF-8):

```
aegis.command.v1\n{id}\n{endpoint_id}\n{command_type}\n{expires epoch seconds}\n{idempotency_key or ""}\n
{key}={value}\n … for each parameter, keys sorted ordinally
```

A shared test vector is asserted in both
`manager/server/test/enforcementEngine.test.js` and
`EndpointDlp.Agent.Tests/RemoteEnforcementTests.cs`.

## Lifecycle

```
pending → acknowledged → accepted → executing → completed | failed | partially_succeeded
pending → expired | cancelled         acknowledged/accepted → expired | cancelled
```

Enforced by the `remote_commands_guard` trigger: repeating the current status
is a no-op; finished commands never change; target and parameters are
immutable. `acknowledged` means *received*, never success. The final ack
carries the structured `enforcement_result`, stored in `enforcement_results`
and linked by `enforcement_result_id` / `result_code`.

Agent mapping (`CommandStatusOf`): succeeded → completed;
partially_succeeded, expired, cancelled → same; everything else
(failed, unsupported, rejected) → failed.

## Cancel

`POST /api/endpoints/:id/commands/:commandId/cancel` (admin/super_admin):
only a `pending` command.
