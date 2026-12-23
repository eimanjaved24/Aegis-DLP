using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services.Policy;

// Central policy evaluation (docs/CENTRAL_POLICY_EVALUATOR.md).
//
// One contract for "what did policy decide, under which policy version, and
// why", shared by the enforcement modules. The rule logic stays where it was
// written and tested (UsbPolicyEvaluator, BluetoothPolicyEvaluator, ...): each
// module registers it as an IPolicyRuleSet, and PolicyEvaluationService runs
// it, stamps the decision with the policy provenance, and applies the
// module's own failure behaviour when the rule set throws. Enforcement (what
// the module does with a decision) stays in the module.
//
// Policies come from the cache PolicyWorker already keeps (the module
// snapshots built in ApplyEffectivePolicies); the service holds no policy
// state of its own.

// Normalised action vocabulary. Each module keeps its own words on the wire
// (UsbActions.Alert, ...); ModuleAction carries them unchanged.
public static class PolicyActions
{
    public const string Allow = "allow";
    public const string Log = "log";     // record only
    public const string Warn = "warn";   // alert / warn the user; not stopped
    public const string Block = "block";
    // No decision was made (the rules failed and the module keeps its
    // previous state). Never treated as allow by a caller.
    public const string None = "none";

    public static int Severity(string action) => action switch
    {
        Block => 3,
        Warn => 2,
        Log => 1,
        _ => 0,
    };
}

// Whether the module will act on the decision (enforced), only record what it
// would have done (observational: a monitor-only policy), or only inform the
// user (advisory).
public static class PolicyEnforcementModes
{
    public const string Enforced = "enforced";
    public const string Observational = "observational";
    public const string Advisory = "advisory";
    public const string None = "none"; // no policy applies
}

public static class PolicyDecisionStatuses
{
    public const string Evaluated = "evaluated";
    public const string NotApplicable = "not_applicable"; // no enabled policy for this module
    // The rule set threw; the decision is the module's fail-safe (see
    // IPolicyRuleSet.OnEvaluationFailure), never a silent allow or block.
    public const string EvaluationFailed = "evaluation_failed";
}

// Which policy (and which version of it) a decision was made under.
public sealed record PolicyProvenance(
    string? PolicyId,
    string? PolicyType,
    int? PolicyVersion,
    string? ContentHash,
    string? ResolvedHash)
{
    public static readonly PolicyProvenance None = new(null, null, null, null, null);

    // From the cached policy item; version and content hash are null for a
    // policy cached from a manager without migration 0059.
    public static PolicyProvenance Of(PolicyItem? policy, string? resolvedHash) => policy is null
        ? None with { ResolvedHash = resolvedHash }
        : new(policy.Id, policy.Type, policy.Version is >= 1 ? policy.Version : null,
            IsContentHash(policy.ContentHash) ? policy.ContentHash : null, resolvedHash);

    public static bool IsContentHash(string? s) =>
        s is { Length: 64 } && s.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f');
}

public sealed record PolicyDecision<TDetail>(
    string DecisionId,
    string Module,
    string Action,          // PolicyActions
    string ModuleAction,    // the module's own action word, as reported in its events
    string ReasonCode,
    string Explanation,
    string? MatchedRule,
    string EnforcementMode, // PolicyEnforcementModes
    string Status,          // PolicyDecisionStatuses
    PolicyProvenance Provenance,
    DateTimeOffset EvaluatedAt,
    TDetail? Detail)        // the module's own decision (UsbDecision, ...); default on failure
{
    public bool Failed => Status == PolicyDecisionStatuses.EvaluationFailed;
}

// A module's rules, as registered with the evaluator.
public interface IPolicyRuleSet<TSnapshot, TSubject, TDetail>
{
    string Module { get; }

    // The policy a decision is attributed to. Usually fixed per snapshot;
    // modules that attribute by outcome (print: a block to the block policy,
    // an allow to the monitor policy) use the decision. detail is default
    // when the rules failed.
    PolicyProvenance ProvenanceOf(TSnapshot snapshot, TDetail? detail);

    // False when no enabled policy of the module applies. The rules still
    // run (modules report "not monitored" decisions); the decision's status
    // is then NotApplicable and its enforcement mode None.
    bool Applies(TSnapshot snapshot);

    string EnforcementModeOf(TSnapshot snapshot);

    TDetail Evaluate(TSnapshot snapshot, TSubject subject);

    // The normalised action, the module's own action word, reason code,
    // human explanation and matched rule of a decision.
    (string Action, string ModuleAction, string Reason, string Explanation, string? MatchedRule) Describe(TDetail detail);

    // The module's existing behaviour when its rules fail. Returning null
    // means "no new decision": the caller keeps whatever state it had
    // (fail-static). A module with a configured fail-open/fail-closed
    // setting returns that decision here instead.
    TDetail? OnEvaluationFailure(TSnapshot snapshot, TSubject subject, Exception error);
}

// Thrown by a module whose existing behaviour on a rule failure is to abandon
// the operation through its own error path (print: the job is released
// unjudged, exactly as when the rules threw before the evaluator existed).
public sealed class PolicyEvaluationFailedException(string module, string explanation)
    : Exception($"{module} policy evaluation failed: {explanation}")
{
    public string Module { get; } = module;
}

public interface IPolicyEvaluationService
{
    PolicyDecision<TDetail> Evaluate<TSnapshot, TSubject, TDetail>(
        IPolicyRuleSet<TSnapshot, TSubject, TDetail> rules, TSnapshot snapshot, TSubject subject);
}

public sealed class PolicyEvaluationService : IPolicyEvaluationService
{
    private readonly Action<string, Exception>? _onFailure;
    private readonly Func<DateTimeOffset> _clock;

    // Shared instance for code that is not built through DI (module statics,
    // tests). Stateless apart from the failure callback.
    public static readonly PolicyEvaluationService Shared = new();

    public PolicyEvaluationService(Action<string, Exception>? onFailure = null, Func<DateTimeOffset>? clock = null)
    {
        _onFailure = onFailure;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public PolicyDecision<TDetail> Evaluate<TSnapshot, TSubject, TDetail>(
        IPolicyRuleSet<TSnapshot, TSubject, TDetail> rules, TSnapshot snapshot, TSubject subject)
    {
        var id = Guid.NewGuid().ToString();
        var now = _clock();
        var mode = rules.Applies(snapshot) ? rules.EnforcementModeOf(snapshot) : PolicyEnforcementModes.None;

        TDetail detail;
        try
        {
            detail = rules.Evaluate(snapshot, subject);
        }
        catch (Exception ex)
        {
            _onFailure?.Invoke(rules.Module, ex);
            var fallback = rules.OnEvaluationFailure(snapshot, subject, ex);
            var provenance = SafeProvenance(rules, snapshot, fallback);
            if (fallback is null)
                return new(id, rules.Module, PolicyActions.None, "", "evaluation_failed",
                    $"policy evaluation failed ({ex.GetType().Name}); previous state kept", null, mode,
                    PolicyDecisionStatuses.EvaluationFailed, provenance, now, default);
            var (fa, fm, fr, fe, fRule) = rules.Describe(fallback);
            return new(id, rules.Module, fa, fm, fr, $"policy evaluation failed ({ex.GetType().Name}); module fail-safe applied: {fe}",
                fRule, mode, PolicyDecisionStatuses.EvaluationFailed, provenance, now, fallback);
        }

        var (action, moduleAction, reason, explanation, matched) = rules.Describe(detail);
        var decided = SafeProvenance(rules, snapshot, detail);
        var status = mode == PolicyEnforcementModes.None ? PolicyDecisionStatuses.NotApplicable : PolicyDecisionStatuses.Evaluated;
        return new(id, rules.Module, action, moduleAction, reason, explanation, matched, mode, status, decided, now, detail);
    }

    private static PolicyProvenance SafeProvenance<TSnapshot, TSubject, TDetail>(IPolicyRuleSet<TSnapshot, TSubject, TDetail> rules, TSnapshot snapshot, TDetail? detail)
    {
        try
        {
            return rules.ProvenanceOf(snapshot, detail);
        }
        catch
        {
            return PolicyProvenance.None;
        }
    }
}
