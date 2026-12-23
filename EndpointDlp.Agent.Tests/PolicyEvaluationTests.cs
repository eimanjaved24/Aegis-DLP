using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.Policy;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using static EndpointDlp.Agent.Tests.UsbTestData;

namespace EndpointDlp.Agent.Tests;

// Central policy evaluator (Services/Policy/PolicyEvaluation.cs) and its USB
// pilot: contract, provenance, failure handling, and that USB decisions and
// enforcement are unchanged by routing through the evaluator.
public sealed class PolicyEvaluationServiceTests
{
    private const string Hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private sealed record Snap(bool On, bool Enforce, PolicyProvenance Provenance);

    private sealed class FakeRules : IPolicyRuleSet<Snap, string, string>
    {
        public Func<string, string> Rule = s => s;
        public Func<string?> Fallback = () => null;
        public string Module => "fake";
        public PolicyProvenance ProvenanceOf(Snap s, string? d) => s.Provenance;
        public bool Applies(Snap s) => s.On;
        public string EnforcementModeOf(Snap s) => s.Enforce ? PolicyEnforcementModes.Enforced : PolicyEnforcementModes.Observational;
        public string Evaluate(Snap s, string subject) => Rule(subject);
        public (string, string, string, string, string?) Describe(string d) =>
            (d == "deny" ? PolicyActions.Block : PolicyActions.Allow, d, "reason_" + d, "explained " + d, "rule:" + d);
        public string? OnEvaluationFailure(Snap s, string subject, Exception e) => Fallback();
    }

    private static readonly PolicyProvenance Prov = new("pid", "block_x", 4, Hash, "set-hash");

    [Fact]
    public void Evaluated_CarriesProvenance_ModeAndAFreshDecisionId()
    {
        var at = DateTimeOffset.Parse("2026-12-14T10:00:00Z");
        var svc = new PolicyEvaluationService(clock: () => at);
        var a = svc.Evaluate(new FakeRules(), new Snap(true, true, Prov), "deny");
        var b = svc.Evaluate(new FakeRules(), new Snap(true, true, Prov), "deny");
        Assert.Equal((PolicyActions.Block, "deny", "reason_deny", "rule:deny"), (a.Action, a.ModuleAction, a.ReasonCode, a.MatchedRule));
        Assert.Equal((PolicyEnforcementModes.Enforced, PolicyDecisionStatuses.Evaluated, "fake"), (a.EnforcementMode, a.Status, a.Module));
        Assert.Same(Prov, a.Provenance);
        Assert.Equal(at, a.EvaluatedAt);
        Assert.True(Guid.TryParse(a.DecisionId, out _));
        Assert.NotEqual(a.DecisionId, b.DecisionId);
        Assert.Equal("deny", a.Detail);
        Assert.False(a.Failed);
    }

    [Fact]
    public void MonitorOnlyIsObservational_NoPolicyIsNotApplicable()
    {
        var svc = new PolicyEvaluationService();
        Assert.Equal(PolicyEnforcementModes.Observational, svc.Evaluate(new FakeRules(), new Snap(true, false, Prov), "deny").EnforcementMode);
        var none = svc.Evaluate(new FakeRules(), new Snap(false, false, PolicyProvenance.None), "ok");
        Assert.Equal((PolicyEnforcementModes.None, PolicyDecisionStatuses.NotApplicable), (none.EnforcementMode, none.Status));
    }

    [Fact]
    public void RuleFailure_WithoutModuleFallback_IsNeitherAllowNorBlock()
    {
        string? failedModule = null;
        var svc = new PolicyEvaluationService(onFailure: (m, _) => failedModule = m);
        var d = svc.Evaluate(new FakeRules { Rule = _ => throw new InvalidOperationException("boom") }, new Snap(true, true, Prov), "x");
        Assert.True(d.Failed);
        Assert.Equal(PolicyActions.None, d.Action);
        Assert.Null(d.Detail);
        Assert.Equal("evaluation_failed", d.ReasonCode);
        Assert.Contains("InvalidOperationException", d.Explanation);
        Assert.Same(Prov, d.Provenance);
        Assert.Equal("fake", failedModule);
    }

    [Fact]
    public void RuleFailure_UsesTheModulesOwnFailSafe()
    {
        var d = new PolicyEvaluationService().Evaluate(
            new FakeRules { Rule = _ => throw new IOException(), Fallback = () => "deny" }, new Snap(true, true, Prov), "x");
        Assert.True(d.Failed);
        Assert.Equal((PolicyActions.Block, "deny"), (d.Action, d.Detail));
        Assert.Contains("fail-safe", d.Explanation);
    }

    [Fact]
    public void Provenance_FromPolicyItem_IgnoresMissingOrMalformedVersionData()
    {
        var item = new PolicyItem("id-1", "block_usb_devices", true, "2026-12-14T00:00:00Z", Version: 3, ContentHash: Hash);
        Assert.Equal(new PolicyProvenance("id-1", "block_usb_devices", 3, Hash, "r"), PolicyProvenance.Of(item, "r"));
        var old = PolicyProvenance.Of(item with { Version = null, ContentHash = null }, "r");
        Assert.Equal((null, null, "id-1"), (old.PolicyVersion, old.ContentHash, old.PolicyId));
        var bad = PolicyProvenance.Of(item with { Version = 0, ContentHash = Hash.ToUpperInvariant() }, "r");
        Assert.Equal((null, null), (bad.PolicyVersion, bad.ContentHash));
        Assert.Equal(new PolicyProvenance(null, null, null, null, "r"), PolicyProvenance.Of(null, "r"));
    }

    [Fact]
    public void PolicyResponse_ParsesVersionFields_AndOlderPayloadsStillParse()
    {
        var json = $$"""{"policies":[{"id":"a","type":"block_usb_devices","enabled":true,"updated_at":"t","version":7,"content_hash":"{{Hash}}"}],"resolved_hash":"h","hash_version":2,"poll_interval_seconds":30}""";
        var r = JsonSerializer.Deserialize<PolicyResponse>(json)!;
        Assert.Equal((7, Hash, 2), (r.Policies[0].Version, r.Policies[0].ContentHash, r.HashVersion));
        var legacy = JsonSerializer.Deserialize<PolicyResponse>("""{"policies":[{"id":"a","type":"t","enabled":true,"updated_at":"t"}],"resolved_hash":"h","poll_interval_seconds":30}""")!;
        Assert.Equal((null, null, null), (legacy.Policies[0].Version, legacy.Policies[0].ContentHash, legacy.HashVersion));
    }
}

public sealed class UsbEvaluatorPilotTests : IDisposable
{
    private const string BlockHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string MonitorHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisUsbEval_" + Guid.NewGuid());
    private readonly FakeUsbDeviceSource _source = new();
    private readonly UsbListSink _sink = new();

    public UsbEvaluatorPilotTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { /* best effort */ }
    }

    private static UsbPolicySnapshot Versioned(bool block, UsbConfig? config, int? version = 5) =>
        UsbPolicySnapshot.FromPolicies(new List<PolicyItem>
        {
            new("11111111-1111-1111-1111-111111111111", UsbPolicyTypes.MonitorUsbDevices, true, "t", Version: version, ContentHash: version is null ? null : MonitorHash),
            new("22222222-2222-2222-2222-222222222222", UsbPolicyTypes.BlockUsbDevices, block, "t", UsbConfig: config, Version: version, ContentHash: version is null ? null : BlockHash),
        }, "set-hash-v2");

    // Lets a test make the evaluator fail on demand, as a broken rule set would.
    private sealed class SwitchableEvaluator : IPolicyEvaluationService
    {
        public bool Fail;
        public PolicyDecision<TDetail> Evaluate<TSnapshot, TSubject, TDetail>(IPolicyRuleSet<TSnapshot, TSubject, TDetail> rules, TSnapshot snapshot, TSubject subject) =>
            Fail
                ? new PolicyEvaluationService().Evaluate(new ThrowingRules<TSnapshot, TSubject, TDetail>(rules), snapshot, subject)
                : PolicyEvaluationService.Shared.Evaluate(rules, snapshot, subject);
    }

    private sealed class ThrowingRules<TS, TU, TD>(IPolicyRuleSet<TS, TU, TD> inner) : IPolicyRuleSet<TS, TU, TD>
    {
        public string Module => inner.Module;
        public PolicyProvenance ProvenanceOf(TS s, TD? d) => inner.ProvenanceOf(s, d);
        public bool Applies(TS s) => inner.Applies(s);
        public string EnforcementModeOf(TS s) => inner.EnforcementModeOf(s);
        public TD Evaluate(TS s, TU u) => throw new InvalidOperationException("rule set failure");
        public (string, string, string, string, string?) Describe(TD d) => inner.Describe(d);
        public TD? OnEvaluationFailure(TS s, TU u, Exception e) => inner.OnEvaluationFailure(s, u, e);
    }

    private UsbDeviceMonitor Monitor(IPolicyEvaluationService? evaluator = null) =>
        new(_source, _sink, new UsbDisabledDeviceStore(_dir), () => false, NullLogger<UsbDeviceMonitor>.Instance, runThread: false, evaluator: evaluator);

    [Fact]
    public void Decisions_AreIdenticalToTheDirectRuleCall_ForEveryFixtureAndPolicyShape()
    {
        var devices = new[] { FlashDrive(), Keyboard(), Hub(), CompositeModem(), KeyboardWithStorage(), DescriptorFailure() }.Select(n => Device(n)).ToList();
        var policies = new[]
        {
            Policy(monitor: true), Policy(legacy: true), Policy(block: true, config: new UsbConfig(BlockedClasses: new() { "mass_storage", "communication" })),
            Policy(block: true, config: new UsbConfig(AllowedDevices: new() { "0781:5581" }, BlockedClasses: new() { "mass_storage" })),
            Policy(block: true, config: new UsbConfig(BlockedDevices: new() { "046d" }, UnknownDeviceAction: "block")),
            Policy(monitor: true, config: new UsbConfig(UnknownDeviceAction: "allow")), UsbPolicySnapshot.Off,
        };
        foreach (var p in policies)
        foreach (var d in devices)
        {
            var direct = UsbPolicyEvaluator.Evaluate(p, d);
            var viaEvaluator = PolicyEvaluationService.Shared.Evaluate(UsbPolicyRuleSet.Instance, p, d);
            Assert.False(viaEvaluator.Failed);
            Assert.Equal((direct.Action, direct.Reason, direct.MatchedRule), (viaEvaluator.Detail!.Action, viaEvaluator.Detail.Reason, viaEvaluator.Detail.MatchedRule));
            Assert.Equal(direct.Functions, viaEvaluator.Detail.Functions);
            Assert.Equal(direct.Action, viaEvaluator.ModuleAction);
        }
    }

    [Fact]
    public void NormalisedActions_AndModes()
    {
        var drive = Device(FlashDrive());
        var block = PolicyEvaluationService.Shared.Evaluate(UsbPolicyRuleSet.Instance, Versioned(true, new UsbConfig(BlockedClasses: new() { "mass_storage" })), drive);
        Assert.Equal((PolicyActions.Block, PolicyEnforcementModes.Enforced), (block.Action, block.EnforcementMode));
        Assert.Equal(("22222222-2222-2222-2222-222222222222", 5, BlockHash, "set-hash-v2"),
            (block.Provenance.PolicyId, block.Provenance.PolicyVersion, block.Provenance.ContentHash, block.Provenance.ResolvedHash));
        var unknown = PolicyEvaluationService.Shared.Evaluate(UsbPolicyRuleSet.Instance, Versioned(false, null), Device(DescriptorFailure()));
        Assert.Equal((PolicyActions.Warn, UsbActions.Alert, PolicyEnforcementModes.Observational), (unknown.Action, unknown.ModuleAction, unknown.EnforcementMode));
        Assert.Equal(MonitorHash, unknown.Provenance.ContentHash);
        var off = PolicyEvaluationService.Shared.Evaluate(UsbPolicyRuleSet.Instance, UsbPolicySnapshot.Off, drive);
        Assert.Equal(PolicyDecisionStatuses.NotApplicable, off.Status);
    }

    [Fact]
    public void Events_CarryVersion_ContentHash_AndDecisionId()
    {
        _source.Plug(FlashDrive());
        var m = Monitor();
        m.Apply(Versioned(true, new UsbConfig(BlockedClasses: new() { "mass_storage" })));
        m.RescanOnce();
        var drive = Assert.Single(_sink.Take(), e => e.Device.DeviceClass == UsbClasses.MassStorage);
        Assert.Equal((UsbActions.Block, UsbEnforcementStatuses.DisabledConfirmed), (drive.Decision, drive.EnforcementStatus));
        Assert.Equal(("22222222-2222-2222-2222-222222222222", 5, BlockHash), (drive.PolicyId, drive.PolicyVersion, drive.PolicyContentHash));
        Assert.True(Guid.TryParse(drive.PolicyDecisionId, out _));

        var json = JsonSerializer.Serialize(drive);
        Assert.Contains("\"policy_version\":5", json);
        Assert.Contains("\"policy_decision_id\"", json);
    }

    [Fact]
    public void Events_FromAnUnversionedPolicy_OmitTheProvenanceFields()
    {
        _source.Plug(FlashDrive());
        var m = Monitor();
        m.Apply(Versioned(true, new UsbConfig(BlockedClasses: new() { "mass_storage" }), version: null));
        m.RescanOnce();
        foreach (var e in _sink.Take())
        {
            Assert.Null(e.PolicyDecisionId);
            var json = JsonSerializer.Serialize(e);
            Assert.DoesNotContain("policy_version", json);
            Assert.DoesNotContain("policy_content_hash", json);
            Assert.DoesNotContain("policy_decision_id", json);
        }
    }

    [Fact]
    public void A_PolicyChange_MakesANewDecisionUnderTheNewVersion()
    {
        _source.Plug(FlashDrive());
        var m = Monitor();
        m.Apply(Versioned(true, new UsbConfig(BlockedClasses: new() { "mass_storage" }), version: 2));
        m.RescanOnce();
        var first = Assert.Single(_sink.Take(), e => e.Device.DeviceClass == UsbClasses.MassStorage);
        m.Apply(Versioned(true, new UsbConfig(AllowedDevices: new() { "0781:5581" }, BlockedClasses: new() { "mass_storage" }), version: 3));
        m.RescanOnce();
        var second = Assert.Single(_sink.Take(), e => e.Device.DeviceClass == UsbClasses.MassStorage);
        Assert.Equal((UsbEventTypes.PolicyApplied, UsbActions.Allow, UsbEnforcementStatuses.Restored, 3),
            (second.EventType, second.Decision, second.EnforcementStatus, second.PolicyVersion));
        Assert.NotEqual(first.PolicyDecisionId, second.PolicyDecisionId);
    }

    [Fact]
    public void EvaluatorFailure_KeepsTheCurrentState_NoSilentAllowOrBlock()
    {
        var evaluator = new SwitchableEvaluator();
        _source.Plug(FlashDrive());
        var m = Monitor(evaluator);
        var blocking = Versioned(true, new UsbConfig(BlockedClasses: new() { "mass_storage" }));
        m.Apply(blocking);
        m.RescanOnce();
        _sink.Take();
        var disabled = _source.Disabled.ToList();
        Assert.NotEmpty(disabled);

        // Rules fail and the policy no longer blocks: nothing is re-enabled
        // (no silent allow) and no new device is disabled (no silent block).
        evaluator.Fail = true;
        m.Apply(Versioned(false, null));
        _source.Plug(FlashDrive(serial: "AA0000000000000000B2", pid: "5582"));
        m.RescanOnce();
        Assert.Empty(_sink.Take());
        Assert.Empty(_source.Enabled);
        Assert.Equal(disabled, _source.Disabled);

        // Rules work again: the pending change is applied, the new drive is seen.
        evaluator.Fail = false;
        m.Apply(Versioned(false, null));
        m.RescanOnce();
        var events = _sink.Take();
        Assert.Contains(events, e => e.EventType == UsbEventTypes.Connected && e.Device.ProductId == "5582");
        Assert.NotEmpty(_source.Enabled);
    }
}

public sealed class BluetoothEvaluatorMigrationTests : IDisposable
{
    private const string BlockHash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisBtEval_" + Guid.NewGuid());
    private readonly FakeBluetoothDeviceSource _source = new();
    private readonly BtSink _sink = new();
    private DateTimeOffset _now = new(2026, 12, 14, 9, 0, 0, TimeSpan.Zero);

    public BluetoothEvaluatorMigrationTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { /* best effort */ }
    }

    private static BluetoothPolicySnapshot Versioned(BluetoothConfig? config, int? version = 6) =>
        BluetoothPolicySnapshot.FromPolicies(new List<PolicyItem>
        {
            new("11111111-1111-1111-1111-111111111111", BluetoothPolicyTypes.MonitorBluetoothDevices, true, "t"),
            new("22222222-2222-2222-2222-222222222222", BluetoothPolicyTypes.BlockBluetoothDevices, config is not null, "t", BluetoothConfig: config,
                Version: version, ContentHash: version is null ? null : BlockHash),
        }, "bt-set-hash");

    private sealed class FailingEvaluator : IPolicyEvaluationService
    {
        public bool Fail;
        public PolicyDecision<TDetail> Evaluate<TSnapshot, TSubject, TDetail>(IPolicyRuleSet<TSnapshot, TSubject, TDetail> rules, TSnapshot snapshot, TSubject subject)
        {
            var d = PolicyEvaluationService.Shared.Evaluate(rules, snapshot, subject);
            return Fail ? d with { Status = PolicyDecisionStatuses.EvaluationFailed, Action = PolicyActions.None, Detail = default } : d;
        }
    }

    private BluetoothDeviceMonitor Monitor(IPolicyEvaluationService? evaluator = null) =>
        new(_source, _sink, new BluetoothStateStore(_dir), NullLogger<BluetoothDeviceMonitor>.Instance, runThread: false, clock: () => _now, evaluator: evaluator);

    private void Tick(BluetoothDeviceMonitor m)
    {
        _now = _now.AddSeconds(30);
        m.RescanOnce();
    }

    [Fact]
    public void Decisions_AreIdenticalToTheDirectRuleCall()
    {
        var records = new[] { BtData.Headphones(), BtData.Keyboard(), BtData.Mouse(), BtData.Phone(),
            BtData.Band(), BtData.BleMouse(), BtData.Serial(), BtData.Mystery() };
        var phoneKey = BtData.Dev(BtData.Phone()).DeviceKey;
        var policies = new[]
        {
            BtData.Policy(monitor: true), BluetoothPolicySnapshot.Off,
            BtData.Policy(block: true, config: new(BlockedCategories: new() { "file_transfer" }, AllowedCategories: new() { "phone" })),
            BtData.Policy(block: true, config: new(BlockedDevices: new() { phoneKey }, UnknownDeviceAction: "block")),
            BtData.Policy(block: true, config: new(RequireApproval: true, UnapprovedDeviceAction: "alert")),
        };
        foreach (var p in policies)
        foreach (var r in records)
        {
            var d = BtData.Dev(r);
            var direct = BluetoothPolicyEvaluator.Evaluate(p, d);
            var via = PolicyEvaluationService.Shared.Evaluate(BluetoothPolicyRuleSet.Instance, p, d);
            Assert.Equal(direct, via.Detail);
            Assert.Equal(direct.Action, via.ModuleAction);
        }
    }

    [Fact]
    public void Events_CarryProvenance_OnlyForAVersionedPolicy()
    {
        var key = BtData.Dev(BtData.Phone()).DeviceKey;
        var m = Monitor();
        m.Apply(Versioned(new(BlockedDevices: new() { key })));
        Tick(m);
        _source.Pair(BtData.Phone());
        Tick(m);
        var e = Assert.Single(_sink.Take());
        Assert.Equal((BluetoothActions.Block, "22222222-2222-2222-2222-222222222222", 6, BlockHash), (e.Decision, e.PolicyId, e.PolicyVersion, e.PolicyContentHash));
        Assert.True(Guid.TryParse(e.PolicyDecisionId, out _));

        // The removal reports the decision that applied, with the same id.
        _source.Devices.Clear();
        Tick(m);
        var gone = Assert.Single(_sink.Take());
        Assert.Equal((BluetoothEventTypes.Removed, e.PolicyDecisionId), (gone.EventType, gone.PolicyDecisionId));

        var m2 = new BluetoothDeviceMonitor(_source, _sink, new BluetoothStateStore(Path.Combine(_dir, "b")), NullLogger<BluetoothDeviceMonitor>.Instance, runThread: false, clock: () => _now);
        m2.Apply(Versioned(new(BlockedDevices: new() { key }), version: null));
        _source.Pair(BtData.Phone());
        Tick(m2);
        var json = JsonSerializer.Serialize(Assert.Single(_sink.Take()));
        Assert.DoesNotContain("policy_decision_id", json);
        Assert.DoesNotContain("policy_version", json);
    }

    [Fact]
    public void EvaluatorFailure_NoEventsNoRemediation_UntilRulesWorkAgain()
    {
        var key = BtData.Dev(BtData.Phone()).DeviceKey;
        var evaluator = new FailingEvaluator { Fail = true };
        var m = Monitor(evaluator);
        m.Apply(Versioned(new(BlockedDevices: new() { key })));
        _source.Pair(BtData.Phone());
        Tick(m);
        Assert.Empty(_sink.Take());
        Assert.Empty(_source.Disabled);

        evaluator.Fail = false;
        Tick(m);
        var e = Assert.Single(_sink.Take());
        Assert.Equal(BluetoothActions.Block, e.Decision);
        Assert.Single(_source.Disabled);
    }
}

public sealed class PrintEvaluatorMigrationTests
{
    private const string MonitorHash = "1111111111111111111111111111111111111111111111111111111111111111";
    private const string BlockHash = "2222222222222222222222222222222222222222222222222222222222222222";
    private readonly FakeSpooler _spooler = new();
    private readonly ListSink _sink = new();
    private readonly PrinterInfo _printer = PrintTestData.Printer();

    private static PrintPolicySnapshot Versioned(bool block, PrintConfig? config, bool versioned = true) =>
        PrintPolicySnapshot.FromPolicies(new List<PolicyItem>
        {
            new("11111111-1111-1111-1111-111111111111", PrintPolicyTypes.MonitorPrinting, true, "t", PrintConfig: config,
                Version: versioned ? 2 : null, ContentHash: versioned ? MonitorHash : null),
            new("22222222-2222-2222-2222-222222222222", PrintPolicyTypes.BlockSensitivePrinting, block, "t", PrintConfig: block ? config : null,
                Version: versioned ? 9 : null, ContentHash: versioned ? BlockHash : null),
        }, "print-set-hash");

    private static readonly PrintConfig BlockAlice = new(BlockedUsers: new() { "alice" });

    private sealed class ThrowingEvaluator : IPolicyEvaluationService
    {
        public PolicyDecision<TDetail> Evaluate<TSnapshot, TSubject, TDetail>(IPolicyRuleSet<TSnapshot, TSubject, TDetail> rules, TSnapshot snapshot, TSubject subject) =>
            PolicyEvaluationService.Shared.Evaluate(rules, snapshot, subject) with { Status = PolicyDecisionStatuses.EvaluationFailed, Action = PolicyActions.None, Detail = default };
    }

    [Fact]
    public void Decisions_AreIdenticalToTheDirectRuleCall()
    {
        var facts = new[]
        {
            new PrintJobFacts("Office Laser", "alice", null, false, "local"), new PrintJobFacts("PDF", "bob", "winword.exe", true, "virtual"),
        };
        var configs = new PrintConfig?[] { null, BlockAlice, new(InspectContent: true), new(AllowedPrinters: new() { "Office Laser" }) };
        foreach (var c in configs)
        foreach (var snap in new[] { Versioned(false, c), Versioned(true, c), PrintTestData.Snapshot(legacy: true), PrintPolicySnapshot.Off })
        foreach (var f in facts)
        foreach (var verdict in new[] { PrintVerdicts.Unclassified, PrintVerdicts.Sensitive, PrintVerdicts.Suspicious, PrintVerdicts.Clean })
        {
            var direct = PrintPolicyEvaluator.Evaluate(snap, f, verdict);
            var via = PolicyEvaluationService.Shared.Evaluate(PrintPolicyRuleSet.Instance, snap, new PrintEvaluationInput(f, verdict));
            Assert.Equal(direct, via.Detail);
            Assert.Equal(snap.PolicyIdFor(direct.Action), via.Provenance.PolicyId);
        }
    }

    [Fact]
    public void ABlockedJob_IsAttributedToTheBlockPolicyVersion_AnAllowedOneToTheMonitorPolicy()
    {
        var blocked = PrintTestData.Job(id: 11, user: "alice");
        _spooler.Add(blocked, PrintTestData.Xps(PrintTestData.FixedPage("hello")));
        var e = PrintHarness.Run(_spooler, _sink, _printer, blocked, Versioned(true, BlockAlice))!;
        Assert.Equal((PrintActions.Block, "22222222-2222-2222-2222-222222222222", 9, BlockHash), (e.Decision, e.PolicyId, e.PolicyVersion, e.PolicyContentHash));
        Assert.True(Guid.TryParse(e.PolicyDecisionId, out _));

        var allowed = PrintTestData.Job(id: 12, user: "bob");
        _spooler.Add(allowed, PrintTestData.Xps(PrintTestData.FixedPage("hello")));
        var a = PrintHarness.Run(_spooler, _sink, _printer, allowed, Versioned(true, BlockAlice))!;
        Assert.Equal((PrintActions.Allow, "11111111-1111-1111-1111-111111111111", 2, MonitorHash), (a.Decision, a.PolicyId, a.PolicyVersion, a.PolicyContentHash));
    }

    [Fact]
    public void AnUnversionedPolicy_SendsNoProvenance()
    {
        var job = PrintTestData.Job(id: 13);
        _spooler.Add(job, PrintTestData.Xps(PrintTestData.FixedPage("hello")));
        var e = PrintHarness.Run(_spooler, _sink, _printer, job, Versioned(true, BlockAlice, versioned: false))!;
        var json = JsonSerializer.Serialize(e);
        Assert.DoesNotContain("policy_decision_id", json);
        Assert.DoesNotContain("policy_version", json);
    }

    [Fact]
    public void RuleFailure_TakesTheExistingErrorPath_NoEventAndNoBlock()
    {
        var job = PrintTestData.Job(id: 14, user: "alice");
        _spooler.Add(job, PrintTestData.Xps(PrintTestData.FixedPage("hello")));
        var processor = new PrintJobProcessor(_spooler, _sink, NullLogger.Instance, pollInterval: TimeSpan.FromMilliseconds(5), evaluator: new ThrowingEvaluator());
        // BlockAlice decides without content, so Observe evaluates up front.
        Assert.Throws<PolicyEvaluationFailedException>(() => processor.Observe(_printer, job, Versioned(true, BlockAlice)));
        Assert.Empty(_spooler.CommandsFor(14));
        Assert.Empty(_sink.Events);
    }
}
