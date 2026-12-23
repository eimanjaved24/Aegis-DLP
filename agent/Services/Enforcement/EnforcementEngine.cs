using System.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;

namespace EndpointDlp.Agent.Services.Enforcement;

// The Central Enforcement Engine: receives an action request, validates it,
// dispatches it to the one adapter registered for (action, target type),
// and turns the adapter's report into a structured EnforcementResult that
// every sink records. It never decides whether to act (the Policy
// Evaluation Engine or an authorized remote command did) and never reports
// more than the adapter observed: an adapter's "succeeded" without a
// read-back is recorded Verified=false.
public sealed class EnforcementEngine : IEnforcementEngine
{
    public const int MaxRememberedKeys = 4096;
    public static readonly TimeSpan DefaultAdapterTimeout = TimeSpan.FromSeconds(30);

    private readonly object _lock = new();
    private readonly Dictionary<(string Action, string Target), IEnforcementAdapter> _adapters = new();
    private readonly List<IEnforcementResultSink> _sinks = new();
    private readonly Dictionary<string, EnforcementResult> _byKey = new(StringComparer.Ordinal);
    private readonly Queue<string> _keyOrder = new();
    private readonly HashSet<string> _inFlight = new(StringComparer.Ordinal);
    private readonly Func<DateTimeOffset> _clock;
    private readonly ILogger _logger;
    private readonly TimeSpan _adapterTimeout;
    private readonly string? _endpointId;

    public EnforcementEngine(ILogger<EnforcementEngine>? logger = null, Func<DateTimeOffset>? clock = null,
        TimeSpan? adapterTimeout = null, string? endpointId = null)
    {
        _logger = logger ?? (ILogger)NullLogger.Instance;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _adapterTimeout = adapterTimeout ?? DefaultAdapterTimeout;
        _endpointId = endpointId;
    }

    public void Register(IEnforcementAdapter adapter)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        lock (_lock)
        {
            foreach (var a in adapter.Descriptor.Actions)
            foreach (var t in adapter.Descriptor.TargetTypes)
            {
                if (_adapters.TryGetValue((a, t), out var existing) && !ReferenceEquals(existing, adapter))
                    throw new InvalidOperationException($"Two enforcement adapters for {a}/{t}: {existing.Descriptor.Name} and {adapter.Descriptor.Name}.");
                _adapters[(a, t)] = adapter;
            }
        }
    }

    public void AddSink(IEnforcementResultSink sink)
    {
        ArgumentNullException.ThrowIfNull(sink);
        lock (_lock) _sinks.Add(sink);
    }

    public IReadOnlyList<EnforcementAdapterDescriptor> Capabilities
    {
        get { lock (_lock) return _adapters.Values.Distinct().Select(a => a.Descriptor).ToList(); }
    }

    public bool Supports(string action, string targetType)
    {
        lock (_lock) return _adapters.ContainsKey((action, targetType));
    }

    public EnforcementResult Execute(EnforcementRequest request) =>
        ExecuteAsync(request, CancellationToken.None).GetAwaiter().GetResult();

    public async Task<EnforcementResult> ExecuteAsync(EnforcementRequest request, CancellationToken ct = default)
    {
        var started = _clock();
        var invalid = Validate(request, started);
        if (invalid is not null) return Finish(request, invalid, null, null, started);

        var key = KeyOf(request);
        IEnforcementAdapter? adapter;
        lock (_lock)
        {
            if (_byKey.TryGetValue(key, out var prior))
                return prior with { Duplicate = true };
            if (!_inFlight.Add(key))
                return Finish(request, AdapterOutcome.Reject("duplicate_in_flight", "The same request is already executing."), null, null, started, record: false);
            _adapters.TryGetValue((request.Action, request.TargetType), out adapter);
        }

        try
        {
            if (adapter is null)
            {
                return Remember(key, Finish(request, AdapterOutcome.NotSupported("no_adapter",
                    $"No enforcement adapter on this agent supports {request.Action} on {request.TargetType}."), null, null, started));
            }

            AdapterOutcome outcome;
            var sw = Stopwatch.StartNew();
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(_adapterTimeout);
                outcome = await adapter.ExecuteAsync(request, timeout.Token).ConfigureAwait(false)
                          ?? AdapterOutcome.Fail("adapter_no_outcome", "The adapter returned no outcome.", attempted: false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                outcome = new AdapterOutcome(EnforcementStatuses.Cancelled, false, false, "cancelled", "Cancelled before the adapter finished.", "cancelled");
            }
            catch (OperationCanceledException)
            {
                // The adapter may have acted before the timeout: unknown, so
                // reported as attempted and unverified, never as success.
                outcome = AdapterOutcome.Fail("adapter_timeout", $"The adapter did not finish within {_adapterTimeout.TotalSeconds:0} s; the action's effect is unknown.", attempted: true);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ENFORCE] Adapter {Adapter} threw for {Action}/{Target}.", adapter.Descriptor.Name, request.Action, request.TargetType);
                outcome = AdapterOutcome.Fail("adapter_exception", "The adapter failed unexpectedly: " + ex.GetType().Name, attempted: true);
            }
            outcome = Normalize(outcome, adapter.Descriptor);
            return Remember(key, Finish(request, outcome, adapter.Descriptor, started, started));
        }
        finally
        {
            lock (_lock) _inFlight.Remove(key);
        }
    }

    public EnforcementResult RecordModuleOutcome(EnforcementRequest request, AdapterOutcome outcome, DateTimeOffset? startedAt = null, string? adapterName = null)
    {
        ArgumentNullException.ThrowIfNull(outcome);
        var now = _clock();
        if (request.Origin != EnforcementOrigins.ModuleReported)
            return Finish(request, AdapterOutcome.Reject("origin_mismatch", "Only module_reported requests can be recorded without execution."), null, null, now);
        var invalid = Validate(request, now, checkExpiry: false);
        if (invalid is not null) return Finish(request, invalid, null, null, now);

        var key = KeyOf(request);
        lock (_lock)
        {
            if (_byKey.TryGetValue(key, out var prior)) return prior with { Duplicate = true };
        }
        var descriptor = new EnforcementAdapterDescriptor(adapterName ?? request.SourceModule, "module", new HashSet<string> { request.Action },
            new HashSet<string> { request.TargetType }, "module-specific", "carried out outside the agent service", false, outcome.Verified,
            "reported by the module", "reported by the module");
        return Remember(key, Finish(request, Normalize(outcome, descriptor), descriptor, startedAt ?? now, startedAt ?? now));
    }

    // An adapter cannot claim a verified result without having attempted
    // anything, nor report success without attempting (except allow).
    private static AdapterOutcome Normalize(AdapterOutcome o, EnforcementAdapterDescriptor d)
    {
        if (!EnforcementStatuses.All.Contains(o.Status) || !EnforcementStatuses.Terminal.Contains(o.Status))
            return AdapterOutcome.Fail("adapter_bad_status", "The adapter reported a non-final status.", o.Attempted);
        var verified = o.Verified && o.Attempted && d.VerificationAvailable
                       && o.Status is EnforcementStatuses.Succeeded or EnforcementStatuses.PartiallySucceeded;
        return o with { Verified = verified };
    }

    private AdapterOutcome? Validate(EnforcementRequest r, DateTimeOffset now, bool checkExpiry = true)
    {
        if (string.IsNullOrWhiteSpace(r.RequestId) || r.RequestId.Length > 128)
            return AdapterOutcome.Reject("invalid_request_id", "The request id is missing or too long.");
        if (!EnforcementOrigins.All.Contains(r.Origin))
            return AdapterOutcome.Reject("invalid_origin", "Unknown request origin.");
        if (!EnforcementActions.All.Contains(r.Action))
            return AdapterOutcome.Reject("invalid_action", "Unknown action type.");
        if (!EnforcementTargetTypes.All.Contains(r.TargetType))
            return AdapterOutcome.Reject("invalid_target_type", "Unknown target type.");
        if (string.IsNullOrWhiteSpace(r.TargetId) || r.TargetId.Length > 2048)
            return AdapterOutcome.Reject("missing_target", "The request names no target.");
        if (string.IsNullOrWhiteSpace(r.SourceModule) || r.SourceModule.Length > 64)
            return AdapterOutcome.Reject("invalid_source_module", "The request names no source module.");
        if (r.Origin == EnforcementOrigins.RemoteCommand && string.IsNullOrWhiteSpace(r.Authorization?.RemoteCommandId))
            return AdapterOutcome.Reject("missing_authorization", "A remote request must carry the authorizing remote command id.");
        if (r.Origin == EnforcementOrigins.LocalPolicy && string.IsNullOrWhiteSpace(r.Policy.DecisionId))
            return AdapterOutcome.Reject("missing_decision", "A policy-driven request must carry the policy decision id.");
        if (r.EndpointId is not null && _endpointId is not null && !string.Equals(r.EndpointId, _endpointId, StringComparison.OrdinalIgnoreCase))
            return AdapterOutcome.Reject("endpoint_mismatch", "The request is addressed to a different endpoint.");
        if (checkExpiry && r.ExpiresAt is { } exp && exp <= now)
            return new AdapterOutcome(EnforcementStatuses.Expired, false, false, "expired", "The request expired before it could be executed.", "expired");
        return null;
    }

    private static string KeyOf(EnforcementRequest r) =>
        string.IsNullOrEmpty(r.IdempotencyKey) ? "req:" + r.RequestId : "key:" + r.IdempotencyKey;

    private EnforcementResult Remember(string key, EnforcementResult result)
    {
        lock (_lock)
        {
            if (_byKey.TryAdd(key, result))
            {
                _keyOrder.Enqueue(key);
                while (_keyOrder.Count > MaxRememberedKeys) _byKey.Remove(_keyOrder.Dequeue());
            }
        }
        return result;
    }

    private EnforcementResult Finish(EnforcementRequest r, AdapterOutcome o, EnforcementAdapterDescriptor? d, DateTimeOffset? startedAt,
        DateTimeOffset received, bool record = true)
    {
        var completed = _clock();
        var result = new EnforcementResult
        {
            ResultId = Guid.NewGuid().ToString(),
            RequestId = string.IsNullOrWhiteSpace(r.RequestId) ? Guid.NewGuid().ToString() : Truncate(r.RequestId, 128),
            Origin = EnforcementOrigins.All.Contains(r.Origin) ? r.Origin : EnforcementOrigins.LocalPolicy,
            SourceModule = string.IsNullOrWhiteSpace(r.SourceModule) ? "unknown" : Truncate(r.SourceModule, 64),
            Action = r.Action,
            TargetType = r.TargetType,
            TargetId = Truncate(r.TargetId ?? "", 2048),
            Status = o.Status,
            Attempted = o.Attempted,
            Verified = o.Verified,
            ResultCode = Truncate(o.ResultCode, 64),
            Explanation = Truncate(o.Explanation, 500),
            FailureReason = o.FailureReason is null ? null : Truncate(o.FailureReason, 300),
            Policy = r.Policy,
            RemoteCommandId = r.Authorization?.RemoteCommandId,
            EndpointId = r.EndpointId ?? _endpointId,
            UserSid = r.UserSid,
            AdapterName = d?.Name,
            AdapterVersion = d?.Version,
            RequestedAt = r.RequestedAt == default ? received : r.RequestedAt,
            StartedAt = startedAt,
            CompletedAt = completed,
            DurationMs = startedAt is { } s ? Math.Max(0, (long)(completed - s).TotalMilliseconds) : 0,
            Data = o.Data ?? new Dictionary<string, string>(),
        };
        if (record) Publish(result);
        return result;
    }

    private void Publish(EnforcementResult result)
    {
        IEnforcementResultSink[] sinks;
        lock (_lock) sinks = _sinks.ToArray();
        var level = result.Status is EnforcementStatuses.Failed or EnforcementStatuses.PartiallySucceeded ? LogLevel.Warning : LogLevel.Information;
        _logger.Log(level, "[ENFORCE] {Module} {Action} {TargetType}: {Status} ({Code}; attempted={Attempted}, verified={Verified}).",
            result.SourceModule, result.Action, result.TargetType, result.Status, result.ResultCode, result.Attempted, result.Verified);
        foreach (var sink in sinks)
        {
            try
            {
                sink.Record(result);
            }
            catch (Exception ex)
            {
                // Recording must never undo or block the action itself.
                _logger.LogError(ex, "[ENFORCE] Could not record the {Action} result {Id}.", result.Action, result.ResultId);
            }
        }
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max];
}
