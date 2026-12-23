using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services.Enforcement;
using EndpointDlp.Agent.Services.Policy;

namespace EndpointDlp.Agent.Services;

public interface IBluetoothEventSink
{
    void Enqueue(BluetoothDeviceEventItem item);
}

public sealed record BluetoothMonitorResult(bool Success, bool Changed, string Detail);

public interface IBluetoothDeviceMonitor
{
    BluetoothMonitorResult Apply(BluetoothPolicySnapshot snapshot);
    bool IsWatching { get; }
}

// What the agent remembers about each device between runs (encrypted at
// %ProgramData%\EndpointDLP\bluetooth-devices.json): enough to tell a newly
// paired device from one that merely reconnected, to reconcile after a
// restart, and to re-enable exactly the device nodes the agent disabled.
public sealed class BluetoothDeviceState
{
    public string FirstSeenAt { get; set; } = "";
    public string LastSeenAt { get; set; } = "";
    public string LastChangedAt { get; set; } = "";
    public bool Present { get; set; }
    public string Paired { get; set; } = BluetoothTriStates.Unknown;
    public string Connected { get; set; } = BluetoothTriStates.Unknown;
    public string Fingerprint { get; set; } = "";
    public List<string> Categories { get; set; } = new();
    public string DecisionKey { get; set; } = "";
    public string Enforcement { get; set; } = BluetoothEnforcementStatuses.NotRequested;
    public int Violations { get; set; }
    public int FailedAttempts { get; set; }
    public string? LastAttemptAt { get; set; }
    public string? AgentDisabledNode { get; set; }
    // The other node(s) of a dual-mode device the agent disabled with it.
    public List<string> AgentDisabledCompanions { get; set; } = new();
    public bool RemovedByAgent { get; set; }
    // The last decision, so a removal event reports what applied to the device.
    public string LastAction { get; set; } = BluetoothActions.Allow;
    public string LastReason { get; set; } = BluetoothDecisionReasons.DefaultAllow;
    public string? LastRule { get; set; }
    public string LastRemediationAction { get; set; } = BluetoothRemediations.None;
    // Provenance of the last decision (0060): set only for a versioned policy.
    public string? LastDecisionId { get; set; }
    public int? LastPolicyVersion { get; set; }
    public string? LastPolicyContentHash { get; set; }

    internal void RecordDecision(PolicyDecision<BluetoothDecision> verdict, BluetoothDecision d)
    {
        (LastAction, LastReason, LastRule) = (d.Action, d.Reason, d.MatchedRule);
        var versioned = verdict.Provenance.PolicyVersion is not null;
        LastDecisionId = versioned ? verdict.DecisionId : null;
        LastPolicyVersion = versioned ? verdict.Provenance.PolicyVersion : null;
        LastPolicyContentHash = versioned ? verdict.Provenance.ContentHash : null;
    }
}

public sealed class BluetoothStateStore
{
    public const int MaxDevices = 1000;
    private readonly string _path;
    private readonly ISecureFileStore _store;

    public BluetoothStateStore(string? configDir = null, ISecureFileStore? store = null)
    {
        var dir = configDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP");
        _path = Path.Combine(dir, "bluetooth-devices.json");
        _store = store ?? new DpapiSecureFileStore(new DpapiEncryptionService());
    }

    public Dictionary<string, BluetoothDeviceState>? Load()
    {
        try
        {
            var bytes = File.Exists(_path) ? _store.ReadDecrypted(_path) : null;
            return bytes is null ? null : JsonSerializer.Deserialize<Dictionary<string, BluetoothDeviceState>>(bytes);
        }
        catch (Exception ex) when (ex is JsonException or IOException or SecureStorageException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public void Save(Dictionary<string, BluetoothDeviceState> state)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        // Keep present devices first, then the most recently seen.
        var kept = state.OrderByDescending(kv => kv.Value.Present).ThenByDescending(kv => kv.Value.LastSeenAt, StringComparer.Ordinal)
            .Take(MaxDevices).ToDictionary(kv => kv.Key, kv => kv.Value);
        _store.WriteEncrypted(_path, JsonSerializer.SerializeToUtf8Bytes(kept));
    }
}

// Watches paired Bluetooth devices and applies Bluetooth device policy.
// Notification-triggered (Classic and LE device interfaces), debounced
// rescans plus a periodic rescan -- connection changes of Classic devices
// are not notified, so the periodic rescan (30 s, local cache only, no radio
// inquiry) also catches those. Every rescan diffs the paired set against
// the last one; nothing is emitted unless something changed. A failed
// enumeration is skipped, never read as "every device was removed".
public sealed class BluetoothDeviceMonitor : IBluetoothDeviceMonitor, IDisposable
{
    public static readonly TimeSpan DefaultRescanInterval = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan RetryAfter = TimeSpan.FromHours(1);
    public const int MaxAttemptsBeforeBackoff = 3;
    private static readonly TimeSpan Debounce = TimeSpan.FromMilliseconds(750);

    private readonly IBluetoothDeviceSource _source;
    private readonly IBluetoothEventSink _sink;
    private readonly BluetoothStateStore _store;
    private readonly ILogger _logger;
    private readonly TimeSpan _rescanInterval;
    private readonly bool _runThread;
    private readonly Func<DateTimeOffset> _clock;
    private readonly string _machine = Environment.MachineName;

    private readonly object _lifecycle = new();
    private readonly AutoResetEvent _wake = new(false);
    private Thread? _thread;
    private bool _watching;
    private volatile bool _stopping;
    private IDisposable? _subscription;
    private volatile BluetoothPolicySnapshot _snapshot = BluetoothPolicySnapshot.Off;
    private volatile bool _policyChanged;

    // Scan-thread state.
    private Dictionary<string, BluetoothDeviceState> _state;
    private readonly bool _hadState;
    private bool _firstScan = true;
    private int _sequence;

    private readonly IPolicyEvaluationService _evaluator;
    private readonly IEnforcementEngine _enforcement;

    public BluetoothDeviceMonitor(IBluetoothDeviceSource source, IBluetoothEventSink sink, BluetoothStateStore store, ILogger<BluetoothDeviceMonitor> logger,
        TimeSpan? rescanInterval = null, bool runThread = true, Func<DateTimeOffset>? clock = null, IPolicyEvaluationService? evaluator = null,
        IEnforcementEngine? enforcement = null)
    {
        _evaluator = evaluator ?? PolicyEvaluationService.Shared;
        // Remediation runs through the Central Enforcement Engine: the same
        // Windows calls as before, dispatched, timed and recorded there.
        _enforcement = enforcement ?? new EnforcementEngine();
        _enforcement.Register(new DeviceNodeAdapter("bluetooth-device-node", EnforcementTargetTypes.BluetoothDeviceNode,
            id => { var r = source.DisableNode(id); return (r.Success, r.Detail); },
            id => { var r = source.EnableNode(id); return (r.Success, r.Detail); },
            id => source.NodeStatus(id)));
        _enforcement.Register(new BluetoothPairingAdapter(
            address => { var r = source.RemovePairing(address); return (r.Success, r.Detail); },
            request => request.Parameters.TryGetValue("device_key", out var key) && VerifyUnpaired(key)));
        _source = source;
        _sink = sink;
        _store = store;
        _logger = logger;
        _rescanInterval = rescanInterval ?? DefaultRescanInterval;
        _runThread = runThread;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        var loaded = store.Load();
        _hadState = loaded is not null;
        _state = loaded ?? new Dictionary<string, BluetoothDeviceState>();
    }

    public bool IsWatching
    {
        get { lock (_lifecycle) return _watching; }
    }

    public BluetoothMonitorResult Apply(BluetoothPolicySnapshot snapshot)
    {
        lock (_lifecycle)
        {
            _snapshot = snapshot;
            _policyChanged = true;
            if (snapshot.WatchingActive && !_watching)
            {
                Start();
                return new(true, true, $"Bluetooth device monitoring started (pairing-request interception: {BluetoothCapabilities.PairingRequestMonitoring}).");
            }
            if (!snapshot.WatchingActive && _watching)
            {
                Stop();
                return new(true, true, "Bluetooth device monitoring stopped; " + RestoreAll());
            }
            if (!snapshot.WatchingActive)
            {
                var pending = _state.Values.Any(s => s.AgentDisabledNode is not null);
                return new(true, false, "Bluetooth device monitoring off; " + (pending ? RestoreAll() : "nothing to restore."));
            }
            _wake.Set();
            return new(true, false, "Bluetooth device monitoring running; policy re-applied to paired devices.");
        }
    }

    private void Start()
    {
        _stopping = false;
        _firstScan = true;
        _subscription = _source.Subscribe(() => _wake.Set(), out var error);
        if (_subscription is null)
            _logger.LogWarning("[BT] Device notifications unavailable ({Error}); relying on a rescan every {Seconds}s.", error, _rescanInterval.TotalSeconds);
        _watching = true;
        if (!_runThread) return; // tests drive RescanOnce themselves
        _thread = new Thread(Loop) { IsBackground = true, Name = "BluetoothDeviceMonitor" };
        _thread.Start();
    }

    private void Stop()
    {
        _stopping = true;
        _wake.Set();
        _subscription?.Dispose();
        _subscription = null;
        _thread?.Join(TimeSpan.FromSeconds(10));
        _thread = null;
        _watching = false;
    }

    public void Dispose()
    {
        lock (_lifecycle)
        {
            if (_watching) Stop();
        }
    }

    private void Loop()
    {
        while (!_stopping)
        {
            try
            {
                RescanOnce();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[BT] Device rescan failed; retrying.");
            }
            if (_wake.WaitOne(_rescanInterval) && !_stopping) Thread.Sleep(Debounce);
        }
    }

    internal void RescanOnce()
    {
        var snapshot = _snapshot;
        var policyChanged = _policyChanged;
        _policyChanged = false;
        var tree = _source.Snapshot();
        if (!tree.Usable)
        {
            _logger.LogWarning("[BT] Device enumeration failed ({Error}); keeping the last known inventory.", tree.Error);
            return;
        }
        var now = _clock().ToString("O");
        var devices = tree.Devices.Select(BluetoothClassifier.Build)
            .GroupBy(d => d.DeviceKey).Select(g => g.First()).ToDictionary(d => d.DeviceKey);
        var reconciling = _firstScan;

        foreach (var (key, st) in _state.Where(kv => kv.Value.Present && !devices.ContainsKey(kv.Key)).ToList())
        {
            var prev = new BluetoothStateMeta(st.Paired, st.Connected, st.Categories);
            st.Present = false;
            st.Paired = BluetoothTriStates.No;
            st.Connected = BluetoothTriStates.No;
            st.LastChangedAt = now;
            var gone = Placeholder(key, st);
            var detail = st.RemovedByAgent ? "pairing removed by the agent" : null;
            Emit(BluetoothEventTypes.Removed, gone, st, snapshot, new BluetoothDecision(st.LastAction, st.LastReason, st.LastRule),
                st.RemovedByAgent ? BluetoothEnforcementStatuses.RemediatedConfirmed : BluetoothEnforcementStatuses.NotRequested,
                detail, prev, reconciling, seenBefore: true, now, remediationAction: st.RemovedByAgent ? BluetoothRemediations.RemovePairing : BluetoothRemediations.None);
            st.RemovedByAgent = false;
        }

        foreach (var d in devices.Values)
        {
            var verdict = _evaluator.Evaluate(BluetoothPolicyRuleSet.Instance, snapshot, d);
            if (verdict.Detail is not { } decision)
            {
                // Fail-static (BluetoothPolicyRuleSet.OnEvaluationFailure).
                _logger.LogError("[BT] Policy evaluation failed for {Device}: {Detail}. Current state kept; retried next scan.", d.DeviceKey, verdict.Explanation);
                continue;
            }
            var decisionKey = $"{decision.Action}|{decision.Reason}|{decision.MatchedRule}|{snapshot.EnforcementActive}|{snapshot.Settings.Remediation}";
            if (!_state.TryGetValue(d.DeviceKey, out var st) || !st.Present)
            {
                var seenBefore = st is not null;
                st ??= new BluetoothDeviceState { FirstSeenAt = now };
                _state[d.DeviceKey] = st;
                var type = reconciling && !_hadState ? BluetoothEventTypes.Discovered : BluetoothEventTypes.Paired;
                var prev = seenBefore ? new BluetoothStateMeta(st.Paired, st.Connected, st.Categories) : null;
                Update(st, d, now, changed: true);
                var (status, detail, action) = Enforce(d, decision, snapshot, st, now, verdict);
                st.DecisionKey = decisionKey;
                st.RecordDecision(verdict, decision);
                st.Enforcement = status;
                st.LastRemediationAction = action;
                Emit(type, d, st, snapshot, decision, status, detail, prev, reconciling && _hadState, seenBefore, now, action);
                continue;
            }

            var prevState = new BluetoothStateMeta(st.Paired, st.Connected, st.Categories);
            var connectionChanged = st.Connected != d.Connected && d.Connected != BluetoothTriStates.Unknown && st.Connected != BluetoothTriStates.Unknown;
            var metadataChanged = st.Fingerprint != d.Fingerprint || st.Paired != d.Paired;
            Update(st, d, now, changed: connectionChanged || metadataChanged);

            var agentDisabled = st.AgentDisabledNode is not null;
            var shouldRemediate = snapshot.EnforcementActive && decision.Action == BluetoothActions.Block;
            var reconcile = (policyChanged || reconciling) && (shouldRemediate != agentDisabled || decisionKey != st.DecisionKey)
                || st.Enforcement is BluetoothEnforcementStatuses.RemediationFailed or BluetoothEnforcementStatuses.Backoff && RetryDue(st)
                // disabled by the agent, yet a node of it is enabled (re-enabled by
                // hand, or the other node of a dual-mode device): disable again
                || shouldRemediate && agentDisabled && !d.Record.IsDisabled && d.Record.InstanceId is not null
                   && snapshot.Settings.Remediation == BluetoothRemediations.DisableDevice;
            if (decisionKey != st.DecisionKey || reconcile)
            {
                var decisionChanged = decisionKey != st.DecisionKey;
                st.DecisionKey = decisionKey;
                st.RecordDecision(verdict, decision);
                string status; string? detail; string action;
                if (!snapshot.Settings.ApplyToPairedDevices && shouldRemediate && !agentDisabled && !reconciling && decisionChanged)
                    (status, detail, action) = (BluetoothEnforcementStatuses.NotRequested,
                        "not applied to an already-paired device (apply_to_paired_devices is off)", BluetoothRemediations.None);
                else
                    (status, detail, action) = Enforce(d, decision, snapshot, st, now, verdict);
                var statusChanged = status != st.Enforcement;
                st.Enforcement = status;
                st.LastRemediationAction = action;
                if (decisionChanged || statusChanged)
                {
                    Emit(BluetoothEventTypes.PolicyApplied, d, st, snapshot, decision, status, detail, prevState, reconciling, seenBefore: true, now, action);
                    continue;
                }
            }
            if (connectionChanged)
                Emit(d.Connected == BluetoothTriStates.Yes ? BluetoothEventTypes.Connected : BluetoothEventTypes.Disconnected,
                    d, st, snapshot, decision, st.Enforcement, null, prevState, reconciling, seenBefore: true, now, st.LastRemediationAction);
            else if (metadataChanged)
                Emit(BluetoothEventTypes.MetadataUpdated, d, st, snapshot, decision, st.Enforcement, null, prevState, reconciling, seenBefore: true, now, st.LastRemediationAction);
        }

        _firstScan = false;
        Persist();
    }

    private static void Update(BluetoothDeviceState st, BluetoothDevice d, string now, bool changed)
    {
        if (string.IsNullOrEmpty(st.FirstSeenAt)) st.FirstSeenAt = now;
        st.LastSeenAt = now;
        if (changed || string.IsNullOrEmpty(st.LastChangedAt)) st.LastChangedAt = now;
        st.Present = true;
        st.Paired = d.Paired;
        st.Connected = d.Connected;
        st.Fingerprint = d.Fingerprint;
        st.Categories = d.Categories.ToList();
    }

    private bool RetryDue(BluetoothDeviceState st) =>
        st.FailedAttempts < MaxAttemptsBeforeBackoff
        || st.LastAttemptAt is null || _clock() - DateTimeOffset.Parse(st.LastAttemptAt) >= RetryAfter;

    // Post-pairing remediation (never pre-pairing prevention), or undoing a
    // previous remediation the policy no longer asks for.
    private (string Status, string? Detail, string Action) Enforce(BluetoothDevice d, BluetoothDecision decision, BluetoothPolicySnapshot snapshot,
        BluetoothDeviceState st, string now, PolicyDecision<BluetoothDecision> verdict)
    {
        var none = BluetoothRemediations.None;
        if (!(snapshot.EnforcementActive && decision.Action == BluetoothActions.Block))
            return st.AgentDisabledNode is not null ? Restore(st) : (BluetoothEnforcementStatuses.NotRequested, null, none);

        if (d.Protected)
        {
            if (st.AgentDisabledNode is not null) Restore(st); // never leave an input device disabled by us
            _logger.LogWarning("[BT] Block decided for {Device} ({Reason}) but it is an input device; not remediated.", d.DeviceKey, decision.Reason);
            return (BluetoothEnforcementStatuses.ProtectedInput, "input device (keyboard / mouse / HID): never remediated", none);
        }

        var mode = snapshot.Settings.Remediation;
        // Never act on a device whose identity is (perhaps only temporarily)
        // unavailable: without an address its key could change between scans.
        if (!d.HasAddress)
            return (BluetoothEnforcementStatuses.RemediationUnsupported, "Bluetooth address unavailable: not remediated without a stable identity", mode);
        if (mode == BluetoothRemediations.DisableDevice && st.AgentDisabledNode is not null && d.Record.IsDisabled)
            return (BluetoothEnforcementStatuses.AlreadyRemediated, "device node disabled by the agent", mode);
        if (st.FailedAttempts >= MaxAttemptsBeforeBackoff && !RetryDue(st))
            return (BluetoothEnforcementStatuses.Backoff, $"{st.FailedAttempts} failed attempt(s); next retry after {RetryAfter.TotalMinutes:0} minutes", mode);

        st.LastAttemptAt = now;
        BluetoothControlResult result;
        bool verified;
        if (mode == BluetoothRemediations.RemovePairing)
        {
            if (d.Record.Address is null)
                return (BluetoothEnforcementStatuses.RemediationUnsupported, "no Bluetooth address to remove the pairing by", mode);
            ReenableBeforeUnpair(st);
            var r = _enforcement.Execute(Request(EnforcementActions.RemovePairing, EnforcementTargetTypes.BluetoothDevice, d.Record.Address, d.DeviceKey, verdict, decision.Reason));
            result = new BluetoothControlResult(Done(r), r.Explanation);
            verified = result.Success && r.Verified;
            if (verified) st.RemovedByAgent = true;
        }
        else
        {
            if (d.Record.InstanceId is null)
                return (BluetoothEnforcementStatuses.RemediationUnsupported, "Windows exposes no device node for this device", mode);
            if (d.Record.IsDisabled && st.AgentDisabledNode is null)
                return (BluetoothEnforcementStatuses.AlreadyRemediated, "device node already disabled (not by the agent); left as is", mode);
            // Every node of the device: a dual-mode device keeps working over
            // the node that is left enabled (a phone's HID runs over Classic).
            result = new BluetoothControlResult(true, "disabled");
            verified = true;
            foreach (var node in d.Record.AllInstanceIds)
            {
                var now0 = _source.NodeStatus(node);
                if (!now0.Present && node != d.Record.InstanceId) continue; // a service node gone with its device
                if (now0 is { Present: true, Disabled: true })
                {
                    Remember(st, d.Record, node);
                    continue;
                }
                var r = _enforcement.Execute(Request(EnforcementActions.DisableDevice, EnforcementTargetTypes.BluetoothDeviceNode, node, d.DeviceKey, verdict, decision.Reason));
                if (!Done(r) && r.Explanation == BluetoothControlDetails.NotDisableable && d.Record.Address is not null)
                {
                    // An input link (a spoofed "keyboard"'s HID) cannot be
                    // disabled while in use; removing the pairing ends it. The
                    // device nodes go with the pairing, so nothing is left to restore.
                    _logger.LogWarning("[BT] {Device}: a node cannot be disabled (input device in use); removing the pairing instead.", d.DeviceKey);
                    mode = BluetoothRemediations.RemovePairing;
                    ReenableBeforeUnpair(st);
                    var rp = _enforcement.Execute(Request(EnforcementActions.RemovePairing, EnforcementTargetTypes.BluetoothDevice, d.Record.Address, d.DeviceKey, verdict, decision.Reason));
                    result = new BluetoothControlResult(Done(rp), Done(rp) ? "removed the pairing: Windows does not allow its input node to be disabled" : rp.Explanation);
                    verified = result.Success && rp.Verified;
                    if (verified)
                    {
                        st.RemovedByAgent = true;
                        st.AgentDisabledNode = null;
                        st.AgentDisabledCompanions.Clear();
                    }
                    break;
                }
                if (!Done(r))
                {
                    result = new BluetoothControlResult(false, r.Explanation);
                    break;
                }
                Remember(st, d.Record, node);
                verified &= r.Verified;
            }
            verified &= result.Success;
        }

        if (!result.Success)
        {
            st.FailedAttempts++;
            _logger.LogWarning("[BT] Remediation ({Mode}) of {Device} failed: {Detail}.", mode, d.DeviceKey, result.Detail);
            return (BluetoothEnforcementStatuses.RemediationFailed, Truncate(result.Detail, 300), mode);
        }
        if (!verified)
        {
            st.FailedAttempts++;
            return (BluetoothEnforcementStatuses.RemediationUnverified,
                mode == BluetoothRemediations.RemovePairing ? "removal reported, but the device still shows as paired" : "disable reported, but Windows does not show the node disabled", mode);
        }
        st.FailedAttempts = 0;
        _logger.LogInformation("[BT] Remediated {Device} after pairing ({Mode}; {Reason}{Rule}).", d.DeviceKey, mode, decision.Reason,
            decision.MatchedRule is null ? "" : ", " + decision.MatchedRule);
        return (BluetoothEnforcementStatuses.RemediatedConfirmed,
            mode == BluetoothRemediations.RemovePairing ? "pairing removed after it was made (post-pairing remediation)" : "device node disabled after pairing (post-pairing remediation)", mode);
    }

    private static bool Done(EnforcementResult r) =>
        r.Attempted && r.Status is EnforcementStatuses.Succeeded or EnforcementStatuses.PartiallySucceeded;

    // Policy-driven when the decision is known; agent_lifecycle when the
    // agent undoes its own earlier disable.
    private EnforcementRequest Request(string action, string targetType, string targetId, string? deviceKey,
        PolicyDecision<BluetoothDecision>? verdict, string reason) => new()
    {
        RequestId = Guid.NewGuid().ToString(),
        Origin = verdict is null ? EnforcementOrigins.AgentLifecycle : EnforcementOrigins.LocalPolicy,
        SourceModule = "bluetooth",
        Action = action,
        TargetType = targetType,
        TargetId = targetId,
        Policy = verdict is null ? new EnforcementPolicyRef(ReasonCode: reason) : new EnforcementPolicyRef(
            verdict.DecisionId, verdict.Provenance.PolicyId, verdict.Provenance.PolicyVersion,
            verdict.Provenance.PolicyVersion is null ? null : verdict.Provenance.ContentHash, reason),
        ReasonCode = reason,
        RequestedAt = _clock(),
        Parameters = deviceKey is null ? new Dictionary<string, string>() : new Dictionary<string, string> { ["device_key"] = deviceKey },
    };

    private bool VerifyUnpaired(string deviceKey)
    {
        for (var i = 0; i < 3; i++)
        {
            var s = _source.Snapshot();
            if (s.Usable && !s.Devices.Select(BluetoothClassifier.Build).Any(x => x.DeviceKey == deviceKey && x.Record.Paired != false)) return true;
            if (_runThread) Thread.Sleep(500);
        }
        return false;
    }

    // Windows does not tear down a DISABLED device node when the pairing is
    // removed (seen on real hardware: a phone's disabled BTHLE\DEV_ node stayed
    // after BluetoothRemoveDevice, so the removal could not be verified and the
    // leftover showed up as a new device). Re-enable what the agent disabled
    // first; the pairing removal right after takes the nodes away.
    private void ReenableBeforeUnpair(BluetoothDeviceState st)
    {
        if (st.AgentDisabledNode is null) return;
        foreach (var node in st.AgentDisabledCompanions.Prepend(st.AgentDisabledNode).ToList())
        {
            if (_source.NodeStatus(node) is not { Present: true, Disabled: true }) continue;
            _enforcement.Execute(Request(EnforcementActions.EnableDevice, EnforcementTargetTypes.BluetoothDeviceNode, node, null, null, "reenable_before_unpair"));
        }
        st.AgentDisabledNode = null;
        st.AgentDisabledCompanions.Clear();
    }

    // Which node the agent disabled: the primary one is AgentDisabledNode, the
    // others of a dual-mode device go into AgentDisabledCompanions.
    private static void Remember(BluetoothDeviceState st, BluetoothDeviceRecord record, string node)
    {
        if (node == record.InstanceId || st.AgentDisabledNode is null) st.AgentDisabledNode ??= node;
        if (node != st.AgentDisabledNode && !st.AgentDisabledCompanions.Contains(node)) st.AgentDisabledCompanions.Add(node);
    }

    private (string Status, string? Detail, string Action) Restore(BluetoothDeviceState st)
    {
        var node = st.AgentDisabledNode!;
        var status = _source.NodeStatus(node);
        if (!status.Present) return (BluetoothEnforcementStatuses.NotRequested, null, BluetoothRemediations.None); // restored when it comes back
        foreach (var other in st.AgentDisabledCompanions.Prepend(node))
        {
            if (_source.NodeStatus(other) is not { Present: true, Disabled: true }) continue;
            var r = _enforcement.Execute(Request(EnforcementActions.EnableDevice, EnforcementTargetTypes.BluetoothDeviceNode, other, null, null, "restore_agent_disabled"));
            if (!Done(r)) return (BluetoothEnforcementStatuses.RestoreFailed, Truncate(r.Explanation, 300), BluetoothRemediations.DisableDevice);
        }
        st.AgentDisabledCompanions.Clear();
        st.AgentDisabledNode = null;
        st.FailedAttempts = 0;
        return (BluetoothEnforcementStatuses.Restored, "re-enabled (previously disabled by the agent)", BluetoothRemediations.DisableDevice);
    }

    private string RestoreAll()
    {
        var mine = _state.Values.Where(s => s.AgentDisabledNode is not null).ToList();
        if (mine.Count == 0) return "nothing to restore.";
        var results = mine.Select(Restore).Select(r => r.Status).ToList();
        Persist();
        return $"{results.Count(r => r == BluetoothEnforcementStatuses.Restored)} of {mine.Count} agent-disabled device(s) re-enabled.";
    }

    private void Persist()
    {
        try
        {
            _store.Save(_state);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[BT] Could not save the Bluetooth device inventory.");
        }
    }

    // A removed device is described from what was last known about it.
    private static BluetoothDevice Placeholder(string key, BluetoothDeviceState st) => new(
        new BluetoothDeviceRecord(null, null, BluetoothTransports.Unknown, null, null, Array.Empty<string>(), null, null, null, false, false, false,
            Array.Empty<string>(), Array.Empty<string>()),
        key, "address", null, st.Categories.Count > 0 ? st.Categories : new List<string> { BluetoothCategories.Unknown },
        Array.Empty<BluetoothCapability>(), "unknown", "partial", new[] { "device no longer paired: last known categories only" });

    private void Emit(string type, BluetoothDevice d, BluetoothDeviceState st, BluetoothPolicySnapshot snapshot, BluetoothDecision decision, string enforcement,
        string? detail, BluetoothStateMeta? previous, bool reconciled, bool seenBefore, string now, string remediationAction)
    {
        var isBlock = decision.Action == BluetoothActions.Block && type != BluetoothEventTypes.Removed;
        if (isBlock && type is BluetoothEventTypes.Paired or BluetoothEventTypes.Discovered or BluetoothEventTypes.PolicyApplied) st.Violations++;
        var risk = BluetoothRiskScorer.Score(d, decision, snapshot, enforcement, Math.Max(0, st.Violations - (isBlock ? 1 : 0)));
        var stage = remediationAction != BluetoothRemediations.None || enforcement != BluetoothEnforcementStatuses.NotRequested && enforcement != BluetoothEnforcementStatuses.ProtectedInput
            ? "post_pairing_remediation" : "none";
        var item = new BluetoothDeviceEventItem(
            EventIdOf(_machine, d.DeviceKey, ++_sequence, now),
            type, d.DeviceKey, now, reconciled, seenBefore,
            new BluetoothDeviceMeta(d.IdentityStatus, d.AddressSuffix, d.Record.Transport, d.Record.Name, d.Record.VendorId, d.Record.VendorIdSource,
                d.Record.ProductId, d.Manufacturer, d.Record.ClassOfDevice is { } cod ? cod.ToString("x6") : null, d.Categories.ToList(),
                d.Capabilities.Select(c => new BluetoothCapabilityItem(c.Category, c.Evidence)).ToList(), d.Record.ServiceUuids.ToList(),
                type == BluetoothEventTypes.Removed ? BluetoothTriStates.No : d.Paired, type == BluetoothEventTypes.Removed ? BluetoothTriStates.No : d.Connected,
                d.Protected, st.FirstSeenAt, st.LastSeenAt, st.LastChangedAt, d.Record.Sources.ToList(), d.MetadataStatus, d.MetadataErrors.ToList()),
            previous,
            decision.Action, decision.Reason, decision.MatchedRule,
            decision.Action == BluetoothActions.Block && !snapshot.EnforcementActive && type != BluetoothEventTypes.Removed,
            snapshot.PolicySource, snapshot.ResolvedHash, snapshot.PolicyId,
            stage, remediationAction, enforcement, Truncate(detail, 300),
            risk.Score, risk.Band, risk.Factors.Select(f => new BluetoothRiskFactorItem(f.Code, f.Points, Truncate(f.Description, 160)!)).ToList(),
            type != BluetoothEventTypes.Removed && BluetoothRiskScorer.ShouldAlert(decision, enforcement, risk, snapshot)
                || type == BluetoothEventTypes.Removed && enforcement == BluetoothEnforcementStatuses.RemediatedConfirmed)
        {
            PolicyDecisionId = st.LastDecisionId,
            PolicyVersion = st.LastDecisionId is null ? null : st.LastPolicyVersion,
            PolicyContentHash = st.LastDecisionId is null ? null : st.LastPolicyContentHash,
        };
        try
        {
            _sink.Enqueue(item);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[BT] Failed to queue the {Type} event for {Device}.", type, d.DeviceKey);
        }
    }

    // Deterministic per (machine, device, sequence, time): a re-queued event
    // keeps its id; the manager ingests each event_id once.
    internal static string EventIdOf(string machine, string deviceKey, int sequence, string at)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"bt|{machine}|{deviceKey}|{sequence}|{at}"));
        hash[6] = (byte)((hash[6] & 0x0F) | 0x50);
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80);
        return new Guid(hash.AsSpan(0, 16)).ToString();
    }

    private static string? Truncate(string? s, int max) => s is null ? null : s.Length <= max ? s : s[..max];
}

// Encrypted, bounded queue + uploader for Bluetooth device events -- same
// design as UsbEventQueue / UsbEventUploader.
public class BluetoothEventQueue : IBluetoothEventSink
{
    public const int MaxQueuedEvents = 20_000;
    private readonly object _lock = new();
    private readonly string _configDir;
    private readonly ISecureFileStore _store;
    private readonly ILogger<BluetoothEventQueue>? _logger;

    public BluetoothEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null, ILogger<BluetoothEventQueue>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP");
        _store = secureFileStore ?? new DpapiSecureFileStore(new DpapiEncryptionService());
        _logger = logger;
    }

    private string QueuePath => Path.Combine(_configDir, "bluetooth-events-queue.jsonl");

    public void Enqueue(BluetoothDeviceEventItem item)
    {
        lock (_lock)
        {
            Directory.CreateDirectory(_configDir);
            if (_store.CountLines(QueuePath) >= MaxQueuedEvents)
            {
                _logger?.LogError("Bluetooth event queue is full ({Max}); dropping the {Type} event for {Device}.", MaxQueuedEvents, item.EventType, item.DeviceKey);
                return;
            }
            _store.AppendEncryptedLine(QueuePath, JsonSerializer.SerializeToUtf8Bytes(item));
        }
    }

    public List<BluetoothDeviceEventItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            var result = new List<BluetoothDeviceEventItem>(maxCount);
            foreach (var bytes in _store.ReadDecryptedLines(QueuePath, maxCount))
            {
                if (result.Count >= maxCount) break;
                try
                {
                    if (JsonSerializer.Deserialize<BluetoothDeviceEventItem>(bytes) is { } item) result.Add(item);
                }
                catch (JsonException)
                {
                    // Skip a corrupt line, keep reading.
                }
            }
            return result;
        }
    }

    public void RemoveFlushed(int count)
    {
        lock (_lock) _store.RemoveLines(QueuePath, count);
    }

    public int Count()
    {
        lock (_lock) return _store.CountLines(QueuePath);
    }
}

public sealed class BluetoothEventUploader : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);
    private const int BatchSize = 100;
    private readonly ILogger<BluetoothEventUploader> _logger;
    private readonly BluetoothEventQueue _queue;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;

    public BluetoothEventUploader(ILogger<BluetoothEventUploader> logger, BluetoothEventQueue queue, ManagerApiClient api, ConfigStore configStore)
    {
        _logger = logger;
        _queue = queue;
        _api = api;
        _configStore = configStore;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(Interval, stoppingToken);
                if (_queue.Count() == 0) continue;
                var identity = _configStore.Load();
                if (identity is null) continue;
                while (!stoppingToken.IsCancellationRequested)
                {
                    var batch = _queue.PeekBatch(BatchSize);
                    if (batch.Count == 0) break;
                    var response = await _api.UploadBluetoothEventsAsync(identity.ApiToken, new BluetoothEventBatchRequest(batch), stoppingToken);
                    _queue.RemoveFlushed(batch.Count);
                    _logger.LogInformation("Flushed {Sent} Bluetooth device event(s) to the manager ({Accepted} accepted).", batch.Count, response.Inserted);
                    if (batch.Count < BatchSize) break;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to flush queued Bluetooth device events -- still buffered locally; retrying next cycle.");
            }
        }
    }
}
