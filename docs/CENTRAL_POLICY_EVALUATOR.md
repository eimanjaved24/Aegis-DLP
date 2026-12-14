# Central policy evaluator (agent)

Code: `agent/Services/Policy/PolicyEvaluation.cs`. Rule sets live beside each
module's existing rules (`UsbPolicyRuleSet` in `UsbSecurity.cs`,
`BluetoothPolicyRuleSet` in `BluetoothSecurity.cs`, `PrintPolicyRuleSet` in
`PrintSecurity.cs`). Tests: `EndpointDlp.Agent.Tests/PolicyEvaluationTests.cs`.

## What it is, and what it deliberately is not

The evaluator is the one place where an agent decision becomes a
`PolicyDecision`: what was decided, under which policy and which version of
it, why, and whether it will be enforced.

- It does **not** replace the modules' rule logic. Each `XxxPolicyEvaluator.Evaluate`
  is registered unchanged as an `IPolicyRuleSet`. The tests prove that every
  decision equals the direct call, across all test fixtures and policy shapes.
- It does **not** enforce. Disabling a device, deleting a print job and so on
  stays in the module, behind its existing safety checks (for example
  `UsbEnforcementPlanner` never disables hubs, input devices or the system disk).
- It keeps **no** policy cache of its own. Policies come from the module
  snapshots that `PolicyWorker.ApplyEffectivePolicies` already builds from the
  cached `PolicyResponse`.
- It is **not** an event pipeline or a risk engine. The repository has no
  central event engine or unified risk engine, so no competing interface was
  created. Decisions reach the manager in each module's existing event,
  extended with three provenance fields.

## Contract

```text
PolicyDecision<TDetail>
  DecisionId        new GUID per evaluation
  Module            usb | bluetooth | print
  Action            allow | log | warn | block | none (none = no decision, see failure)
  ModuleAction      the module's own word, as in its events (e.g. "alert")
  ReasonCode        the module's reason code (unchanged vocabulary)
  Explanation       human-readable
  MatchedRule       the rule that decided, if any
  EnforcementMode   enforced | observational | advisory | none
  Status            evaluated | not_applicable | evaluation_failed
  Provenance        PolicyId, PolicyType, PolicyVersion, ContentHash, ResolvedHash
  EvaluatedAt       timestamp
  Detail            the module's own decision (UsbDecision, ...)

IPolicyRuleSet<TSnapshot, TSubject, TDetail>
  Module, Applies(snapshot), EnforcementModeOf(snapshot),
  Evaluate(snapshot, subject), Describe(detail),
  ProvenanceOf(snapshot, detail), OnEvaluationFailure(snapshot, subject, error)
```

`ProvenanceOf` receives the decision because print attributes by outcome (a
block to the block or legacy policy, an allow to the monitor policy). The
provenance always names the same policy as the event's existing `policy_id`.

`IPolicyEvaluationService` is registered as a singleton in `Program.cs` and
injected into the USB monitor, the Bluetooth monitor and the print processor.
`PolicyEvaluationService.Shared` serves code and tests not built through DI.
The service is stateless.

## Failure behaviour

The brief is that evaluator failure must not block everything and must not
allow sensitive operations; each module keeps its own behaviour. None of the
three migrated modules has a fail-open or fail-closed setting for its rules,
so the behaviour they already had is preserved exactly:

| Module | Before (rules threw) | Now (`OnEvaluationFailure` returns null) |
|---|---|---|
| USB | the scan aborted: nothing enabled or disabled | **fail-static**: this device keeps its current decision and enforcement (nothing re-enabled, nothing newly disabled), an error is logged, and it is retried on the next scan; no event is sent |
| Bluetooth | the scan aborted | **fail-static**, as for USB; no remediation started or undone |
| Print | `PrintJobMonitor` caught the exception and released the job unjudged | the processor throws `PolicyEvaluationFailedException` into that same path, so the job is released unjudged and the existing warning is logged |

A failed decision has `Status = evaluation_failed` and `Action = none`, never
`allow`. A module that one day gains a fail-open or fail-closed setting returns
that decision from `OnEvaluationFailure`. The service then marks it as a
fail-safe decision in the explanation and still reports `evaluation_failed`.

## Provenance on events (migration 0060)

USB, Bluetooth and print events gain three optional fields:

- `policy_version`
- `policy_content_hash`
- `policy_decision_id`

The agent sends them **only when the manager supplied a policy version**, so an
updated agent never sends fields an older manager would reject. The existing
`policy_id` and `policy_hash` (the effective-set hash) are unchanged.

On the manager:

- `lib/policyProvenance.js` validates the fields: version 1–999999999,
  64 lowercase hex, UUID, and a version or hash only together with a decision id;
- the database checks the same rule (`policy_provenance_is_valid`);
- each table has a partial index on `policy_decision_id`.

Bluetooth also persists the last decision's id, version and hash in its device
state, so a `removed` event reports the decision that applied.

## Integration contract for a future event or risk engine

A downstream consumer can join any migrated module's event to:

- the exact policy version (`policy_versions` on `(policy_id, policy_version)`);
- the policy content (`policy_content_hash`);
- the endpoint's whole policy set at the time (`policy_hash`, the effective-set hash).

`policy_decision_id` identifies one decision across re-sent batches. Events
are ingested once per `event_id`. A module's risk score (Bluetooth, print)
remains its own, as before.
