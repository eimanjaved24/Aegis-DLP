using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services.Enforcement;
using EndpointDlp.Agent.Services.Policy;

namespace EndpointDlp.Agent.Services;

public interface IUsbEventSink
{
    void Enqueue(UsbDeviceEventItem item);
}

public sealed record UsbMonitorResult(bool Success, bool Changed, string Detail);

public interface IUsbDeviceMonitor
{
    // Applies a policy snapshot: starts / stops monitoring, re-evaluates
    // connected devices and reconciles enforcement. Never throws.
    UsbMonitorResult Apply(UsbPolicySnapshot snapshot);
    bool IsWatching { get; }
}

// Device instance ids the agent itself disabled, persisted (encrypted) so a
// restart or a policy removal can re-enable exactly those -- never a device
// someone disabled by hand.
public sealed class UsbDisabledDeviceStore
{
    public const int MaxEntries = 500;
    private readonly string _path;
    private readonly ISecureFileStore _store;
    private readonly object _lock = new();

    public UsbDisabledDeviceStore(string? configDir = null, ISecureFileStore? store = null)
    {
        var dir = configDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP");
        _path = Path.Combine(dir, "usb-disabled-devices.json");
        _store = store ?? new DpapiSecureFileStore(new DpapiEncryptionService());
    }

    public HashSet<string> Load()
    {
        lock (_lock)
        {
            try
            {
                var bytes = File.Exists(_path) ? _store.ReadDecrypted(_path) : null;
                return bytes is null
                    ? new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                    : new HashSet<string>(JsonSerializer.Deserialize<List<string>>(bytes) ?? new(), StringComparer.OrdinalIgnoreCase);
            }
            catch (Exception ex) when (ex is JsonException or IOException or SecureStorageException or UnauthorizedAccessException)
            {
                return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            }
        }
    }

    public void Save(IEnumerable<string> ids)
    {
        lock (_lock)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            _store.WriteEncrypted(_path, JsonSerializer.SerializeToUtf8Bytes(ids.Take(MaxEntries).ToList()));
        }
    }
}

// Watches USB devices and applies USB device policy.
//
// Change detection is snapshot-based: a CM_Register_Notification callback
// (USB device and disk interfaces) only *signals* a rescan, debounced; a
// rescan also runs every RescanInterval to recover from missed
// notifications. Each rescan diffs the device set against the last one, so
// duplicate notifications produce nothing, a device removed and re-inserted
// gets a new connection_id (a reconnect, not a duplicate), and devices
// present at start are "discovered". One dedicated thread does all scanning
// and enforcement: no thread-pool use, no busy polling.
public sealed class UsbDeviceMonitor : IUsbDeviceMonitor, IDisposable
{
    public static readonly TimeSpan DefaultRescanInterval = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan Debounce = TimeSpan.FromMilliseconds(750);

    private readonly IUsbDeviceSource _source;
    private readonly IUsbEventSink _sink;
    private readonly UsbDisabledDeviceStore _disabledStore;
    private readonly Func<bool> _legacyDriverDisabled;
    private readonly ILogger _logger;
    private readonly TimeSpan _rescanInterval;
    private readonly string _machine = Environment.MachineName;
    private readonly IPolicyEvaluationService _evaluator;
    private readonly IEnforcementEngine _enforcement;

    private readonly object _lifecycle = new();
    private readonly AutoResetEvent _wake = new(false);
    private Thread? _thread;
    private bool _watching;
    private readonly bool _runThread;
    private volatile bool _stopping;
    private IDisposable? _subscription;
    private volatile UsbPolicySnapshot _snapshot = UsbPolicySnapshot.Off;
    private volatile bool _policyChanged;

    // Scan-thread state.
    private readonly Dictionary<string, Tracked> _tracked = new(StringComparer.OrdinalIgnoreCase);
    private HashSet<string> _disabledByAgent;
    private bool _firstScan = true;

    private sealed class Tracked
    {
        public required UsbDevice Device;
        public required string ConnectionId;
        public int Sequence;
        public required string DecisionKey;
        public required string ModeKey;
        public required string Enforcement;
        public string Scope = UsbEnforcementScopes.None;
        public UsbDecision? Decision;
        public PolicyDecision<UsbDecision>? Verdict; // the evaluator's envelope of Decision (id, provenance)
        public UsbPolicySnapshot? Snapshot; // the policy the decision and enforcement were made under
    }

    public UsbDeviceMonitor(IUsbDeviceSource source, IUsbEventSink sink, UsbDisabledDeviceStore disabledStore, Func<bool> legacyDriverDisabled,
        ILogger<UsbDeviceMonitor> logger, TimeSpan? rescanInterval = null, bool runThread = true, IPolicyEvaluationService? evaluator = null,
        IEnforcementEngine? enforcement = null)
    {
        _evaluator = evaluator ?? PolicyEvaluationService.Shared;
        // Device-node changes run through the Central Enforcement Engine (the
        // same CfgMgr32 calls as before, now dispatched, timed and recorded).
        _enforcement = enforcement ?? new EnforcementEngine();
        _enforcement.Register(new DeviceNodeAdapter("usb-device-node", EnforcementTargetTypes.UsbDeviceNode,
            id => { var r = source.Disable(id); return (r.Success, r.Detail); },
            id => { var r = source.Enable(id); return (r.Success, r.Detail); },
            id => { var st = source.Status(id); return (st.Present, st.Disabled); }));
        _source = source;
        _sink = sink;
        _disabledStore = disabledStore;
        _legacyDriverDisabled = legacyDriverDisabled;
        _logger = logger;
        _rescanInterval = rescanInterval ?? DefaultRescanInterval;
        _runThread = runThread;
        _disabledByAgent = disabledStore.Load();
    }

    public bool IsWatching
    {
        get { lock (_lifecycle) return _watching; }
    }

    public UsbMonitorResult Apply(UsbPolicySnapshot snapshot)
    {
        lock (_lifecycle)
        {
            var previous = _snapshot;
            _snapshot = snapshot;
            _policyChanged = true;
            if (snapshot.WatchingActive && !_watching)
            {
                Start();
                return new(true, true, "USB device monitoring started.");
            }
            if (!snapshot.WatchingActive && _watching)
            {
                Stop();
                var restored = RestoreAll();
                return new(true, true, $"USB device monitoring stopped; {restored}");
            }
            if (!snapshot.WatchingActive)
            {
                // Not watching, but a cached list of agent-disabled devices
                // (e.g. from before a restart) must still be undone.
                var restored = _disabledByAgent.Count > 0 ? RestoreAll() : "nothing to restore.";
                return new(true, false, "USB device monitoring off; " + restored);
            }
            _wake.Set();
            return new(true, previous != snapshot, "USB device monitoring running; policy re-applied to connected devices.");
        }
    }

    private void Start()
    {
        _stopping = false;
        _firstScan = true;
        _tracked.Clear();
        _subscription = _source.Subscribe(() => _wake.Set(), out var error);
        if (_subscription is null)
            _logger.LogWarning("[USB] Device notifications unavailable ({Error}); relying on a rescan every {Seconds}s.", error, _rescanInterval.TotalSeconds);
        _watching = true;
        if (!_runThread) return; // tests drive RescanOnce themselves
        _thread = new Thread(Loop) { IsBackground = true, Name = "UsbDeviceMonitor" };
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
                _logger.LogError(ex, "[USB] Device rescan failed; retrying.");
            }
            if (_wake.WaitOne(_rescanInterval) && !_stopping)
                Thread.Sleep(Debounce); // coalesce a burst of notifications into one rescan
        }
    }

    // One rescan: diff, evaluate, enforce, report. Internal for tests.
    internal void RescanOnce()
    {
        var snapshot = _snapshot;
        var policyChanged = _policyChanged;
        _policyChanged = false;

        var tree = _source.Snapshot();
        if (tree.Error is not null && tree.Nodes.Count == 0)
        {
            _logger.LogWarning("[USB] Device enumeration failed: {Error}", tree.Error);
            return;
        }
        var devices = UsbDeviceClassifier.Build(tree);
        var present = devices.ToDictionary(d => d.InstanceId, StringComparer.OrdinalIgnoreCase);
        var keyOf = devices.ToDictionary(d => d.InstanceId, d => d.DeviceKey, StringComparer.OrdinalIgnoreCase);

        // A node the agent disabled that Windows now shows enabled was
        // unplugged and plugged in again between scans: a disabled device sends
        // no removal notice, and a replugged one can come back enabled. Treat
        // it as a new connection so the block is applied again.
        foreach (var d in devices)
        {
            if (!_tracked.ContainsKey(d.InstanceId)) continue;
            var escaped = (_disabledByAgent.Contains(d.InstanceId) && !d.IsDisabled)
                || d.Interfaces.Any(i => _disabledByAgent.Contains(i.InstanceId) && !i.IsDisabled);
            if (!escaped) continue;
            var t = _tracked[d.InstanceId];
            _tracked.Remove(d.InstanceId);
            Emit(UsbEventTypes.Removed, t, t.Snapshot ?? snapshot, t.Decision ?? Evaluate(snapshot, t.Device), t.Enforcement, null, t.Scope, keyOf, atArrival: false);
            foreach (var id in new[] { d.InstanceId }.Concat(d.Interfaces.Select(i => i.InstanceId))) _disabledByAgent.Remove(id);
        }

        foreach (var gone in _tracked.Keys.Where(k => !present.ContainsKey(k)).ToList())
        {
            var t = _tracked[gone];
            _tracked.Remove(gone);
            Emit(UsbEventTypes.Removed, t, t.Snapshot ?? snapshot, t.Decision ?? Evaluate(snapshot, t.Device), t.Enforcement, null, t.Scope, keyOf, atArrival: false);
        }

        var disabledBefore = _disabledByAgent.Count;
        var modeKey = $"{snapshot.EnforcementActive}|{snapshot.LegacyBlockUsbStorage}";
        foreach (var d in devices)
        {
            var verdict = _evaluator.Evaluate(UsbPolicyRuleSet.Instance, snapshot, d);
            if (verdict.Detail is not { } decision)
            {
                // Fail-static (UsbPolicyRuleSet.OnEvaluationFailure): no new
                // decision; a tracked device keeps its decision and enforcement,
                // a new one is picked up again on the next scan.
                _logger.LogError("[USB] Policy evaluation failed for {Device}: {Detail}. Current state kept; retried next scan.", d.DeviceKey, verdict.Explanation);
                if (_tracked.TryGetValue(d.InstanceId, out var kept)) kept.Device = d;
                continue;
            }
            var decisionKey = $"{decision.Action}|{decision.Reason}|{decision.MatchedRule}";
            if (!_tracked.TryGetValue(d.InstanceId, out var t))
            {
                // New connection (or present when monitoring started).
                var (status, detail, scope) = Enforce(d, decision, snapshot, connected: true, verdict);
                t = new Tracked { Device = d, ConnectionId = Guid.NewGuid().ToString(), DecisionKey = decisionKey, ModeKey = modeKey, Enforcement = status, Scope = scope, Decision = decision, Verdict = verdict, Snapshot = snapshot };
                _tracked[d.InstanceId] = t;
                Emit(_firstScan ? UsbEventTypes.Discovered : UsbEventTypes.Connected, t, snapshot, decision, status, detail, scope, keyOf, atArrival: !_firstScan);
                continue;
            }

            var metadataChanged = t.Device.Fingerprint != d.Fingerprint;
            t.Device = d;
            // Re-enforce when this device's decision changed, when the
            // enforcement mode changed and the device is (or was) affected,
            // or when its disabled state no longer matches the policy.
            var affected = decision.Action == UsbActions.Block || t.Enforcement != UsbEnforcementStatuses.NotRequested;
            if (decisionKey != t.DecisionKey || policyChanged && (modeKey != t.ModeKey && affected || NeedsReconcile(d, decision, snapshot)))
            {
                var decisionChanged = decisionKey != t.DecisionKey;
                t.DecisionKey = decisionKey;
                t.ModeKey = modeKey;
                if (!snapshot.Settings.ApplyToConnectedDevices && decision.Action == UsbActions.Block && t.Enforcement == UsbEnforcementStatuses.NotRequested)
                {
                    // Admin chose not to apply new blocks to devices already
                    // connected: report the decision, act on the next connect.
                    t.Decision = decision;
                    t.Verdict = verdict;
                    t.Snapshot = snapshot;
                    Emit(UsbEventTypes.PolicyApplied, t, snapshot, decision, UsbEnforcementStatuses.NotRequested,
                        "not applied to an already-connected device (apply_to_connected_devices is off)", UsbEnforcementScopes.None, keyOf, atArrival: false);
                    continue;
                }
                var (status, detail, scope) = Enforce(d, decision, snapshot, connected: false, verdict);
                var statusChanged = status != t.Enforcement;
                t.Enforcement = status;
                t.Scope = scope;
                t.Decision = decision;
                t.Verdict = verdict;
                t.Snapshot = snapshot;
                if (decisionChanged || statusChanged)
                    Emit(UsbEventTypes.PolicyApplied, t, snapshot, decision, status, detail, scope, keyOf, atArrival: false);
            }
            else if (metadataChanged)
            {
                Emit(UsbEventTypes.MetadataUpdated, t, t.Snapshot ?? snapshot, t.Decision ?? decision, t.Enforcement, null, t.Scope, keyOf, atArrival: false);
            }
        }

        // Devices the agent disabled earlier that are no longer present stay
        // listed (re-enabled or re-disabled when they come back).
        if (_disabledByAgent.Count != disabledBefore) PersistDisabled();
        _firstScan = false;
    }

    private static UsbDecision Evaluate(UsbPolicySnapshot snapshot, UsbDevice d) => UsbPolicyEvaluator.Evaluate(snapshot, d);

    private bool NeedsReconcile(UsbDevice d, UsbDecision decision, UsbPolicySnapshot snapshot)
    {
        var shouldBeDisabled = snapshot.EnforcementActive && decision.Action == UsbActions.Block;
        var agentDisabled = d.Interfaces.Any(i => _disabledByAgent.Contains(i.InstanceId)) || _disabledByAgent.Contains(d.InstanceId);
        return shouldBeDisabled != agentDisabled;
    }

    // Brings the device's nodes to the state the decision asks for:
    // disables the planned targets when enforcement is on and the decision
    // is block; otherwise re-enables anything the agent disabled before.
    private (string Status, string? Detail, string Scope) Enforce(UsbDevice d, UsbDecision decision, UsbPolicySnapshot snapshot, bool connected,
        PolicyDecision<UsbDecision> verdict)
    {
        var mine = new[] { d.InstanceId }.Concat(d.Interfaces.Select(i => i.InstanceId)).Where(_disabledByAgent.Contains).Distinct().ToList();
        if (!(snapshot.EnforcementActive && decision.Action == UsbActions.Block))
        {
            if (mine.Count > 0) return Restore(mine);
            return LegacyStatus(d, decision, snapshot);
        }

        var plan = UsbEnforcementPlanner.Plan(d, decision);
        if (plan.RefusedStatus is not null)
        {
            if (mine.Count > 0) Restore(mine); // never leave an essential device disabled by us
            _logger.LogWarning("[USB] Block decided for {Device} ({Reason}) but not enforced: {Detail}.", d.DeviceKey, decision.Reason, plan.Detail);
            return (plan.RefusedStatus, plan.Detail, UsbEnforcementScopes.None);
        }
        if (plan.Targets.Count == 0)
            return LegacyStatus(d, decision, snapshot);

        // Re-enable agent-disabled nodes that are no longer targeted (e.g. a
        // narrower policy now targets one interface instead of the device).
        var stale = mine.Where(m => !plan.Targets.Contains(m, StringComparer.OrdinalIgnoreCase)).ToList();
        if (stale.Count > 0) Restore(stale);

        var failures = new List<string>();
        int confirmed = 0, already = 0, unconfirmed = 0;
        foreach (var target in plan.Targets)
        {
            var before = _source.Status(target);
            if (!before.Present) { failures.Add("device gone before it could be disabled"); continue; }
            if (before.Disabled)
            {
                already++;
                if (!_disabledByAgent.Contains(target)) _logger.LogInformation("[USB] {Device} target already disabled (not by the agent); left as is.", d.DeviceKey);
                continue;
            }
            var result = _enforcement.Execute(NodeRequest(EnforcementActions.DisableDevice, target, d, verdict, decision.Reason));
            if (!result.Attempted || result.Status is not (EnforcementStatuses.Succeeded or EnforcementStatuses.PartiallySucceeded))
            {
                failures.Add(result.Explanation);
                continue;
            }
            _disabledByAgent.Add(target);
            if (result.Verified) confirmed++; else unconfirmed++;
        }
        PersistDisabled();

        string status = failures.Count > 0 && confirmed + already + unconfirmed == 0 ? UsbEnforcementStatuses.DisableFailed
            : failures.Count > 0 || unconfirmed > 0 ? UsbEnforcementStatuses.DisableUnconfirmed
            : confirmed == 0 ? UsbEnforcementStatuses.AlreadyDisabled
            : UsbEnforcementStatuses.DisabledConfirmed;
        var detail = plan.Detail + (failures.Count > 0 ? "; " + string.Join("; ", failures.Distinct()) : "")
            + (unconfirmed > 0 ? $"; {unconfirmed} target(s) not reported disabled yet (a restart may be pending)" : "");
        var level = status is UsbEnforcementStatuses.DisableFailed or UsbEnforcementStatuses.DisableUnconfirmed ? LogLevel.Warning : LogLevel.Information;
        _logger.Log(level, "[USB] Block {Device} ({Classes}; {Reason}{Rule}): {Status} -- {Detail}.", d.DeviceKey, string.Join(",", d.Classes),
            decision.Reason, decision.MatchedRule is null ? "" : ", " + decision.MatchedRule, status, detail);
        return (status, Truncate(detail, 300), plan.Scope);
    }

    // A device-node request: policy-driven when the decision is known (block),
    // agent_lifecycle when the agent undoes its own earlier disable.
    private static EnforcementRequest NodeRequest(string action, string nodeId, UsbDevice? d, PolicyDecision<UsbDecision>? verdict, string reason) => new()
    {
        RequestId = Guid.NewGuid().ToString(),
        Origin = verdict is null ? EnforcementOrigins.AgentLifecycle : EnforcementOrigins.LocalPolicy,
        SourceModule = "usb",
        Action = action,
        TargetType = EnforcementTargetTypes.UsbDeviceNode,
        TargetId = nodeId,
        Policy = verdict is null ? new EnforcementPolicyRef(ReasonCode: reason) : new EnforcementPolicyRef(
            verdict.DecisionId, verdict.Provenance.PolicyId, verdict.Provenance.PolicyVersion,
            verdict.Provenance.PolicyVersion is null ? null : verdict.Provenance.ContentHash, reason),
        ReasonCode = reason,
        RequestedAt = DateTimeOffset.UtcNow,
        Parameters = d is null ? new Dictionary<string, string>() : new Dictionary<string, string> { ["device_key"] = d.DeviceKey },
    };

    private (string Status, string? Detail, string Scope) LegacyStatus(UsbDevice d, UsbDecision decision, UsbPolicySnapshot snapshot)
    {
        if (!snapshot.LegacyBlockUsbStorage || d.StorageDriver is null) return (UsbEnforcementStatuses.NotRequested, null, UsbEnforcementScopes.None);
        if (decision.Reason == UsbDecisionReasons.LegacyUsbStor || d.StorageDriver == UsbStorageDrivers.UsbStor)
            return _legacyDriverDisabled()
                ? (UsbEnforcementStatuses.LegacyDriverDisabled, "block_usb_storage: the USBSTOR driver is disabled", UsbEnforcementScopes.DriverWide)
                : (UsbEnforcementStatuses.DisableFailed, "block_usb_storage is on but the USBSTOR driver is not disabled", UsbEnforcementScopes.DriverWide);
        return (UsbEnforcementStatuses.LegacyNotCovered,
            $"block_usb_storage disables USBSTOR only; this storage device uses {d.StorageDriver} and is not blocked by it", UsbEnforcementScopes.None);
    }

    private (string Status, string? Detail, string Scope) Restore(List<string> ids)
    {
        var failed = new List<string>();
        foreach (var id in ids)
        {
            var status = _source.Status(id);
            if (!status.Present) continue; // re-enabled when it comes back
            if (status.Disabled)
            {
                var r = _enforcement.Execute(NodeRequest(EnforcementActions.EnableDevice, id, null, null, "restore_agent_disabled"));
                if (!r.Attempted || r.Status is not (EnforcementStatuses.Succeeded or EnforcementStatuses.PartiallySucceeded))
                {
                    failed.Add(r.Explanation);
                    continue;
                }
            }
            _disabledByAgent.Remove(id);
        }
        PersistDisabled();
        return failed.Count == 0
            ? (UsbEnforcementStatuses.Restored, "re-enabled (previously disabled by the agent)", UsbEnforcementScopes.None)
            : (UsbEnforcementStatuses.RestoreFailed, Truncate(string.Join("; ", failed.Distinct()), 300), UsbEnforcementScopes.None);
    }

    private string RestoreAll()
    {
        if (_disabledByAgent.Count == 0) return "nothing to restore.";
        var count = _disabledByAgent.Count;
        var (status, detail, _) = Restore(_disabledByAgent.ToList());
        return $"{count} agent-disabled device node(s): {status}{(detail is null ? "" : " (" + detail + ")")}; {_disabledByAgent.Count} not present (restored when reconnected).";
    }

    private void PersistDisabled()
    {
        try
        {
            _disabledStore.Save(_disabledByAgent);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[USB] Could not save the list of agent-disabled devices.");
        }
    }

    private void Emit(string eventType, Tracked t, UsbPolicySnapshot snapshot, UsbDecision decision, string enforcement, string? detail, string scope,
        IReadOnlyDictionary<string, string> keyOf, bool atArrival)
    {
        var d = t.Device;
        t.Sequence++;
        var wouldBlock = decision.Action == UsbActions.Block && !snapshot.EnforcementActive && decision.Reason != UsbDecisionReasons.LegacyUsbStor;
        var item = new UsbDeviceEventItem(
            EventIdOf(_machine, d.DeviceKey, t.ConnectionId, t.Sequence),
            eventType,
            d.DeviceKey,
            t.ConnectionId,
            DateTimeOffset.UtcNow.ToString("O"),
            MetaOf(d, keyOf),
            snapshot.WatchingActive ? decision.Action : UsbActions.Allow,
            snapshot.WatchingActive ? decision.Reason : UsbDecisionReasons.NotMonitored,
            decision.MatchedRule,
            wouldBlock,
            snapshot.PolicySource,
            snapshot.ResolvedHash,
            snapshot.PolicyId,
            enforcement,
            Truncate(detail, 300),
            scope,
            UsbEnforcementPlanner.MountPrevention(d, enforcement, atArrival),
            UsbEnforcementPlanner.ChargingStatus(enforcement))
        {
            PolicyVersion = Provenance(t)?.PolicyVersion,
            PolicyContentHash = Provenance(t)?.ContentHash,
            PolicyDecisionId = Provenance(t) is null ? null : t.Verdict!.DecisionId,
        };
        try
        {
            _sink.Enqueue(item);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[USB] Failed to queue the {Type} event for {Device}.", eventType, d.DeviceKey);
        }
    }

    // Provenance is reported only when the manager gave the policy a version
    // (0059+), which is also when it accepts these event fields (0060).
    private static PolicyProvenance? Provenance(Tracked t) =>
        t.Verdict?.Provenance is { PolicyVersion: not null } p ? p : null;

    internal static UsbDeviceMeta MetaOf(UsbDevice d, IReadOnlyDictionary<string, string> keyOf) => new(
        d.VendorId, d.ProductId, d.Revision, d.SerialStatus, d.SerialHash, d.SerialSuffix, d.DeviceClass, d.Classes.ToList(),
        d.Interfaces.Select(i => new UsbInterfaceMeta(i.Number, i.Class, i.ClassCode, i.SubclassCode, i.ProtocolCode, i.Service, i.Essential)).ToList(),
        d.IsComposite, d.IsHub,
        d.ParentInstanceId is not null && keyOf.TryGetValue(d.ParentInstanceId, out var parentKey) ? parentKey : null,
        d.FriendlyName, d.Manufacturer, d.Service, d.SetupClass, d.StorageDriver, d.IsSystemDisk, d.Essential, d.EssentialReasons.ToList(),
        d.ProblemCode, "windows_device_record", "not_attempted", d.MetadataStatus, d.MetadataErrors.ToList());

    // Deterministic, so a re-queued event keeps its id (the manager ingests
    // each event_id once).
    internal static string EventIdOf(string machine, string deviceKey, string connectionId, int sequence)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes($"usb|{machine}|{deviceKey}|{connectionId}|{sequence}"));
        hash[6] = (byte)((hash[6] & 0x0F) | 0x50);
        hash[8] = (byte)((hash[8] & 0x3F) | 0x80);
        return new Guid(hash.AsSpan(0, 16)).ToString();
    }

    private static string? Truncate(string? s, int max) => s is null ? null : s.Length <= max ? s : s[..max];
}
