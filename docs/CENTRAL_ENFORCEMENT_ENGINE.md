# Central Enforcement Engine

`agent/Services/Enforcement/` — one place on the endpoint where enforcement
actions are executed, or (for actions executed by the browser extension or the
session helper) recorded, with one structured result per action.

## Boundaries

| Component | Role | Never does |
|---|---|---|
| Policy Engine (`CENTRAL_POLICY_EVALUATOR.md`) | Decides (decision id, policy id/version/content hash, reason) | Execute |
| **Enforcement Engine** | Executes a decided or authorised action via an adapter; reports what happened | Decide policy; score risk |
| Event Engine | Correlates events | Execute |
| Risk Engine | Scores | Act |

## Contracts (`EnforcementContracts.cs`)

- `EnforcementRequest` — RequestId, Origin, SourceModule, Action, TargetType,
  TargetId (required); Policy (`EnforcementPolicyRef`), Authorization
  (`EnforcementAuthorization`), EndpointId, UserSid, ResourcePath, process
  identity, ReasonCode, RequestedAt, ExpiresAt, IdempotencyKey, Parameters,
  and a non-serialised `LocalOperand` for in-process objects (e.g. the
  pending print job).
- Origins: `local_policy` (requires a decision id), `remote_command`
  (requires a command id), `module_reported` (an outcome the extension or
  helper produced), `agent_lifecycle` (the agent undoing its own action, e.g.
  re-enabling a device it disabled).
- Statuses: pending, accepted, executing, succeeded, failed, unsupported,
  rejected, expired, cancelled, partially_succeeded.
- `EnforcementResult` carries **Attempted** and **Verified** separately.
  A success is *verified* only when the adapter read the effect back
  (e.g. the device node reports disabled, the process handle is signalled,
  the original file is gone and the quarantined copy's hash matches).
- `IEnforcementAdapter` — descriptor (name, version, actions, target types,
  required permissions, platform limitations, reversible, verification
  available, execution and failure behaviour) + `ExecuteAsync`.

## Engine behaviour (`EnforcementEngine.cs`)

1. **Validate**: ids, origin, action, target type, target, module name,
   authorization for remote, decision id for local policy, endpoint match,
   expiry. Failure → `rejected` with a code (`invalid_*`, `missing_*`,
   `endpoint_mismatch`, `expired`).
2. **Idempotency**: a bounded cache (4096 keys) of finished results plus an
   in-flight set. A repeated key returns the earlier result marked
   `Duplicate`; a concurrent one returns `duplicate_in_flight`.
3. **Dispatch** by (action, target type). No adapter → `unsupported`
   (`no_adapter`) — never success.
4. **Timeout** 30 s per adapter → `failed` / `adapter_timeout`, attempted.
   Exceptions → `failed` / `adapter_exception`. Cancellation → `cancelled`.
5. **Normalise**: an adapter cannot claim verified without attempting, or
   without declaring verification in its descriptor.
6. **Sinks**: every result goes to each sink; a sink failure never fails the
   action. Production sink: `EnforcementResultQueue` (DPAPI-encrypted JSONL,
   20 000 max) → `EnforcementResultUploader` (30 s, batches of 100) →
   `POST /api/agents/enforcement-results`.

`RecordModuleOutcome(request, outcome, adapterName)` records an outcome
produced elsewhere through the same validation, normalisation and sinks.

## Registration (`Program.cs`)

Singleton engine with the result queue sink and the Allow, Quarantine,
Process and Notification adapters. USB, Bluetooth and Print monitors register
their own adapters on the shared engine (constructor parameter; a private
engine is created when none is passed, so existing tests and callers are
unchanged).

## Not in scope

Endpoint isolation (design only), bulk or scheduled commands, the legacy
driver-wide `block_usb_storage` and reactive `block_file_copy` paths.
