using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using static EndpointDlp.Agent.Tests.BtData;

namespace EndpointDlp.Agent.Tests;

// ------------------------------------------------------------------------------------------
// Identification and classification (pure)
// ------------------------------------------------------------------------------------------

public class BluetoothClassificationTests
{
    [Fact]
    public void Addresses_AreNormalized_AndHashedLikeTheManager()
    {
        Assert.Equal("A0B1C2D3E4F5", BluetoothIdentifiers.NormalizeAddress(" a0:b1:c2:d3:e4:f5 "));
        Assert.Equal("A0B1C2D3E4F5", BluetoothIdentifiers.NormalizeAddress("A0-B1-C2-D3-E4-F5"));
        Assert.Null(BluetoothIdentifiers.NormalizeAddress("00:00:00:00:00:00"));
        Assert.Null(BluetoothIdentifiers.NormalizeAddress("A0B1C2D3E4"));
        Assert.Null(BluetoothIdentifiers.NormalizeAddress("G0B1C2D3E4F5"));
        // Same vector as manager/server/test/bluetoothSecurity.test.js.
        Assert.Equal("bt-5a7743b953ea01053df74e99", BluetoothIdentifiers.DeviceKeyForAddress("A0B1C2D3E4F5"));
        Assert.Equal("…:E4:F5", BluetoothIdentifiers.AddressSuffix("A0B1C2D3E4F5"));
    }

    [Theory]
    [InlineData("headphones", new[] { "audio" })]
    [InlineData("keyboard", new[] { "keyboard" })]
    [InlineData("mouse", new[] { "mouse" })]
    [InlineData("phone", new[] { "file_transfer", "network", "phone" })]
    [InlineData("band", new[] { "health" })]
    [InlineData("blemouse", new[] { "input" })]
    [InlineData("serial", new[] { "serial" })]
    [InlineData("mystery", new[] { "unknown" })]
    public void Classification_IsEvidenceBased_AndMultiCategory(string which, string[] expected)
    {
        var r = which switch
        {
            "headphones" => Headphones(), "keyboard" => Keyboard(), "mouse" => Mouse(), "phone" => Phone(), "band" => Band(),
            "blemouse" => BleMouse(), "serial" => Serial(), _ => Mystery(),
        };
        var d = Dev(r);
        Assert.Equal(expected, d.Categories);
        Assert.All(d.Capabilities, c => Assert.False(string.IsNullOrEmpty(c.Evidence)));
    }

    [Fact]
    public void Classification_IsDeterministic_AndKeepsEvidence()
    {
        var a = Dev(Phone());
        var b = Dev(Phone());
        Assert.Equal(a.Categories, b.Categories);
        Assert.Equal(a.Capabilities, b.Capabilities);
        Assert.Contains(a.Capabilities, c => c is { Category: "file_transfer", Evidence: "service:1105" });
        Assert.Contains(a.Capabilities, c => c is { Category: "file_transfer", Evidence: "class_of_device:object_transfer" });
        Assert.Contains(Dev(Band()).Capabilities, c => c.Evidence == "gatt:180d");
    }

    [Fact]
    public void ManufacturerComesOnlyFromADeviceId_NeverFromTheName()
    {
        Assert.Equal("unknown", Dev(Rec("A1A1A1A1A1A1", name: "Apple AirPods", cod: 0x240418)).Manufacturer);
        Assert.Equal("Bluetooth SIG vendor 004c", Dev(Phone()).Manufacturer);
        Assert.Equal("USB-IF vendor 046d", Dev(Keyboard()).Manufacturer);
    }

    [Fact]
    public void AddressesEmbeddedInNames_AreRedacted()
    {
        Assert.Equal("Tracker-[address]", BluetoothIdentifiers.Sanitize("Tracker-A1B2C3D4E5F6", 128));
        Assert.Equal("Tag [address] v2", BluetoothIdentifiers.Sanitize("Tag a1:b2:c3:d4:e5:f6 v2", 128));
        Assert.Equal("HC-05", BluetoothIdentifiers.Sanitize("HC-05", 128));
    }

    [Fact]
    public void MissingIdentity_IsExplicit()
    {
        var d = Dev(Mystery());
        Assert.Equal("instance_only", d.IdentityStatus);
        Assert.Null(d.AddressSuffix);
        Assert.Equal("unavailable", d.MetadataStatus);
        Assert.Contains("Bluetooth address not exposed", d.MetadataErrors);
        Assert.Equal(BluetoothTriStates.Unknown, Dev(Band()).Connected); // LE connection state is not exposed
    }

    [Fact]
    public void InputDevices_AreProtected()
    {
        Assert.True(Dev(Keyboard()).Protected);
        Assert.True(Dev(Mouse()).Protected);
        Assert.True(Dev(BleMouse()).Protected);
        Assert.False(Dev(Headphones()).Protected);
    }
}

// ------------------------------------------------------------------------------------------
// Rules, precedence, risk (pure)
// ------------------------------------------------------------------------------------------

public class BluetoothPolicyTests
{
    private static BluetoothDecision Eval(BluetoothConfig c, BluetoothDeviceRecord r) => BluetoothPolicyEvaluator.Evaluate(Policy(block: true, config: c), Dev(r));

    [Fact]
    public void Rules_NormalizeAndMatchOnlyRealIdentifiers()
    {
        var key = Dev(Headphones()).DeviceKey;
        Assert.Equal(key, BluetoothDeviceRule.Normalize(" " + key.ToUpperInvariant().Replace("BT-", "bt-") + " "));
        Assert.Null(BluetoothDeviceRule.Normalize("A0:B1:C2:D3:E4:F5")); // raw addresses are converted by the manager, never stored
        Assert.Null(BluetoothDeviceRule.Normalize("vendor:apple"));
        Assert.True(BluetoothDeviceRule.Matches("vendor:sig:004c", Dev(Phone())));
        Assert.True(BluetoothDeviceRule.Matches("vendor:sig:004c:7111", Dev(Phone())));
        Assert.False(BluetoothDeviceRule.Matches("vendor:usb:004c", Dev(Phone())));   // source must match
        Assert.False(BluetoothDeviceRule.Matches("vendor:sig:004c", Dev(Headphones()))); // no Device ID: never matches
        Assert.False(BluetoothDeviceRule.Matches(key, Dev(Mystery())));
    }

    [Fact]
    public void Precedence_DeviceBlock_DeviceAllow_CategoryBlock_CategoryAllow_Unknown_Unapproved_Default()
    {
        var phone = Phone();
        var key = Dev(phone).DeviceKey;
        Assert.Equal(BluetoothDecisionReasons.BlockedDeviceRule, Eval(new(BlockedDevices: new() { key }, AllowedDevices: new() { "vendor:sig:004c" }), phone).Reason);
        Assert.Equal(BluetoothDecisionReasons.AllowedDeviceRule, Eval(new(AllowedDevices: new() { key }, BlockedCategories: new() { "file_transfer" }), phone).Reason);
        Assert.Equal((BluetoothActions.Block, "category:file_transfer"),
            (Eval(new(BlockedCategories: new() { "file_transfer" }, AllowedCategories: new() { "phone" }), phone).Action,
             Eval(new(BlockedCategories: new() { "file_transfer" }, AllowedCategories: new() { "phone" }), phone).MatchedRule));
        Assert.Equal(BluetoothDecisionReasons.AllowedCategory, Eval(new(AllowedCategories: new() { "audio" }, RequireApproval: true), Headphones()).Reason);
        Assert.Equal((BluetoothActions.Alert, BluetoothDecisionReasons.UnknownDevice), Pair(Eval(new(), Mystery())));
        Assert.Equal((BluetoothActions.Alert, BluetoothDecisionReasons.UnapprovedDevice), Pair(Eval(new(RequireApproval: true), Headphones())));
        Assert.Equal((BluetoothActions.Block, BluetoothDecisionReasons.UnapprovedDevice), Pair(Eval(new(RequireApproval: true, UnapprovedDeviceAction: "block"), Headphones())));
        Assert.Equal(BluetoothDecisionReasons.DefaultAllow, Eval(new(), Headphones()).Reason);
    }

    [Fact]
    public void MissingFields_AreNotABlanketBlock_AndProtectedCategoriesCantBeBlocked()
    {
        var s = BluetoothSecuritySettings.From(new BluetoothConfig(BlockedCategories: new() { "keyboard", "mouse", "input", "audio", "bogus" },
            UnapprovedDeviceAction: "allow", Remediation: "nuke", AlertMinRisk: 500), null);
        Assert.Equal(new[] { "audio" }, s.BlockedCategories);
        Assert.Equal(BluetoothActions.Alert, s.UnapprovedDeviceAction); // "allow" isn't a valid unapproved action
        Assert.Equal(BluetoothRemediations.DisableDevice, s.Remediation);
        Assert.Equal(50, s.AlertMinRisk);
        var d = BluetoothSecuritySettings.Default;
        Assert.False(d.RequireApproval);
        Assert.Empty(d.BlockedCategories);
        Assert.Equal(BluetoothActions.Alert, d.UnknownDeviceAction);
    }

    [Fact]
    public void Risk_IsDeterministic_FactorsSumToTheScore_AndBandsAreDocumented()
    {
        var phone = Dev(Phone());
        var policy = Policy(block: true, config: new(BlockedDevices: new() { phone.DeviceKey }));
        var decision = BluetoothPolicyEvaluator.Evaluate(policy, phone);
        var r1 = BluetoothRiskScorer.Score(phone, decision, policy, BluetoothEnforcementStatuses.RemediatedConfirmed, 0);
        var r2 = BluetoothRiskScorer.Score(phone, decision, policy, BluetoothEnforcementStatuses.RemediatedConfirmed, 0);
        Assert.Equal(r1.Score, r2.Score);
        Assert.Equal(r1.Factors, r2.Factors);
        Assert.Equal(r1.Score, r1.Factors.Sum(f => f.Points));
        Assert.Equal(75, r1.Score); // blocked rule 60 + file transfer 10 + network 5
        Assert.Equal("critical", r1.Band);

        // Normal device: 0, low.
        var hp = Dev(Headphones());
        Assert.Equal((0, "low"), (BluetoothRiskScorer.Score(hp, BluetoothPolicyEvaluator.Evaluate(Policy(monitor: true), hp), Policy(monitor: true), "not_requested", 0) is var n ? (n.Score, n.Band) : default));
        // Borderline: unknown device = no address 15 + unknown category 10 = 25 -> medium.
        var m = Dev(Mystery());
        var rm = BluetoothRiskScorer.Score(m, BluetoothPolicyEvaluator.Evaluate(Policy(monitor: true), m), Policy(monitor: true), "not_requested", 0);
        Assert.Equal((25, "medium"), (rm.Score, rm.Band));
        // Clamped at 100 without double counting the file-transfer category block.
        var ft = Policy(block: true, config: new(BlockedCategories: new() { "file_transfer" }));
        var rf = BluetoothRiskScorer.Score(phone, BluetoothPolicyEvaluator.Evaluate(ft, phone), ft, BluetoothEnforcementStatuses.RemediationFailed, 10);
        Assert.DoesNotContain(rf.Factors, f => f.Code == "capability:file_transfer");
        Assert.True(rf.Score <= 100);
        Assert.Equal(rf.Score, rf.Factors.Sum(f => f.Points));
        // Explicitly allowed: capped at 15 (conflicting evidence never exceeds the cap).
        var allowed = Policy(block: true, config: new(AllowedDevices: new() { phone.DeviceKey }));
        var ra = BluetoothRiskScorer.Score(phone, BluetoothPolicyEvaluator.Evaluate(allowed, phone), allowed, "not_requested", 3);
        Assert.Equal(15, ra.Score);
        Assert.Equal(ra.Score, ra.Factors.Sum(f => f.Points));
    }

    [Fact]
    public void Alerts_FollowPolicyAndThreshold()
    {
        var hp = Dev(Headphones());
        var p = Policy(monitor: true, config: new(AlertMinRisk: 10));
        var allow = new BluetoothDecision(BluetoothActions.Allow, BluetoothDecisionReasons.DefaultAllow, null);
        Assert.False(BluetoothRiskScorer.ShouldAlert(allow, "not_requested", new BluetoothRisk(5, "low", Array.Empty<BluetoothRiskFactor>()), p));
        Assert.True(BluetoothRiskScorer.ShouldAlert(allow, "not_requested", new BluetoothRisk(10, "low", Array.Empty<BluetoothRiskFactor>()), p));
        Assert.True(BluetoothRiskScorer.ShouldAlert(allow, BluetoothEnforcementStatuses.RemediationFailed, new BluetoothRisk(0, "low", Array.Empty<BluetoothRiskFactor>()), p));
        Assert.True(BluetoothRiskScorer.ShouldAlert(new(BluetoothActions.Alert, BluetoothDecisionReasons.UnknownDevice, null), "not_requested",
            new BluetoothRisk(0, "low", Array.Empty<BluetoothRiskFactor>()), p));
        Assert.NotNull(hp);
    }

    private static (string, string) Pair(BluetoothDecision d) => (d.Action, d.Reason);
}

// ------------------------------------------------------------------------------------------
// Monitor: inventory, pairing detection, remediation, reconciliation
// ------------------------------------------------------------------------------------------

public sealed class BluetoothMonitorTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisBtTests_" + Guid.NewGuid());
    private readonly FakeBluetoothDeviceSource _source = new();
    private readonly BtSink _sink = new();
    private DateTimeOffset _now = new(2026, 10, 11, 9, 0, 0, TimeSpan.Zero);

    public BluetoothMonitorTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { /* best effort */ }
    }

    private BluetoothDeviceMonitor Monitor() =>
        new(_source, _sink, new BluetoothStateStore(_dir), NullLogger<BluetoothDeviceMonitor>.Instance, runThread: false, clock: () => _now);

    private void Tick(BluetoothDeviceMonitor m, int seconds = 30)
    {
        _now = _now.AddSeconds(seconds);
        m.RescanOnce();
    }

    [Fact]
    public void FirstRun_DiscoversPairedDevices_ThenOnlyChangesAreReported()
    {
        _source.Pair(Headphones());
        _source.Pair(Keyboard());
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        Tick(m);
        var first = _sink.Take();
        Assert.Equal(new[] { "discovered", "discovered" }, first.Select(e => e.EventType));
        Assert.All(first, e => Assert.False(e.Reconciled));
        for (var i = 0; i < 3; i++) { _source.Notify?.Invoke(); Tick(m); } // duplicate notifications / polls
        Assert.Empty(_sink.Take());

        _source.Pair(Phone());
        Tick(m);
        var paired = Assert.Single(_sink.Take());
        Assert.Equal(("paired", false), (paired.EventType, paired.SeenBefore));
        Assert.Equal(new[] { "file_transfer", "network", "phone" }, paired.Device.Categories);
        Assert.Equal("…:E4:F5", paired.Device.AddressSuffix);

        _source.Unpair("D0B1C2D3E4F5");
        Tick(m);
        var removed = Assert.Single(_sink.Take());
        Assert.Equal(("removed", "no"), (removed.EventType, removed.Device.Paired));
        Assert.Equal(paired.DeviceKey, removed.DeviceKey);

        _source.Pair(Phone());
        Tick(m);
        var again = Assert.Single(_sink.Take());
        Assert.Equal(("paired", true), (again.EventType, again.SeenBefore)); // reappeared
        Assert.Equal(paired.Device.FirstSeenAt, again.Device.FirstSeenAt);
    }

    [Fact]
    public void ConnectionChanges_AreTheirOwnEvents_AndReconnectIsNotAPairing()
    {
        _source.Pair(Headphones());
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        Tick(m);
        _sink.Take();
        _source.Set("A0B1C2D3E4F5", r => r with { Connected = true });
        Tick(m);
        var c = Assert.Single(_sink.Take());
        Assert.Equal(("connected", "no", "yes"), (c.EventType, c.PreviousState!.Connected, c.Device.Connected));
        _source.Set("A0B1C2D3E4F5", r => r with { Connected = false });
        Tick(m);
        Assert.Equal("disconnected", Assert.Single(_sink.Take()).EventType);
    }

    [Fact]
    public void EnumerationFailure_IsNotRemoval()
    {
        _source.Pair(Headphones());
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        Tick(m);
        _sink.Take();
        _source.Fail = true;
        Tick(m);
        Assert.Empty(_sink.Take());
        _source.Fail = false;
        Tick(m);
        Assert.Empty(_sink.Take());
    }

    [Fact]
    public void Restart_ReconcilesAgainstTheSavedInventory()
    {
        _source.Pair(Headphones());
        _source.Pair(Phone());
        var m1 = Monitor();
        m1.Apply(Policy(monitor: true));
        Tick(m1);
        _sink.Take();

        // While the agent is not running: the phone is unpaired, a band is paired.
        _source.Unpair("D0B1C2D3E4F5");
        _source.Pair(Band());
        var m2 = Monitor();
        m2.Apply(Policy(monitor: true));
        Tick(m2);
        var events = _sink.Take().OrderBy(e => e.EventType).ToList();
        Assert.Equal(new[] { "paired", "removed" }, events.Select(e => e.EventType));
        Assert.All(events, e => Assert.True(e.Reconciled));
        // The headphones (unchanged) produced nothing.
        Assert.DoesNotContain(events, e => e.Device.Categories.Contains("audio"));
    }

    [Fact]
    public void Blocking_DisablesTheDeviceAfterPairing_Verified_AndRestoresWhenThePolicyChanges()
    {
        var m = Monitor();
        var key = Dev(Phone()).DeviceKey;
        m.Apply(Policy(monitor: true, block: true, config: new(BlockedDevices: new() { key })));
        Tick(m);
        _source.Pair(Phone());
        Tick(m);
        var e = Assert.Single(_sink.Take());
        Assert.Equal((BluetoothActions.Block, "remediated_confirmed", "disable_device", "post_pairing_remediation"),
            (e.Decision, e.EnforcementStatus, e.RemediationAction, e.EnforcementStage));
        Assert.True(e.Alert);
        Assert.Single(_source.Disabled);
        Tick(m);
        Assert.Empty(_sink.Take()); // already remediated: nothing new

        m.Apply(Policy(monitor: true));
        Tick(m);
        var restored = Assert.Single(_sink.Take());
        Assert.Equal(("policy_applied", "restored"), (restored.EventType, restored.EnforcementStatus));
        Assert.Single(_source.Enabled);
    }

    // A phone paired as a Bluetooth mouse (found on real hardware): Windows has a
    // Classic node (BTHENUM\DEV_) and an LE node (BTHLE\DEV_) for the same
    // address, and the HID service node beside them (not under them). Disabling
    // the device nodes alone left the mouse working.
    private static BluetoothDeviceRecord DualModePhoneMouse(string address = "C4710F2FF8E9") =>
        Rec(address, name: "Phone", cod: 0x5a020c, services: new[] { "1105", "1115", "111f", "1124" }) with
        {
            CompanionInstanceIds = new[] { $@"BTHLE\DEV_{address}\7&111822dc&0&{address}",
                $@"BTHENUM\{{00001124-0000-1000-8000-00805f9b34fb}}_VID&0001038f_PID&0000\7&35e9ef48&0&{address}_C00000000" },
        };

    [Fact]
    public void Blocking_a_dual_mode_device_disables_every_node_and_restores_every_node()
    {
        var m = Monitor();
        m.Apply(Policy(monitor: true, block: true));
        Tick(m);
        var phone = DualModePhoneMouse();
        Assert.NotNull(Dev(phone).Spoof); // declares input, offers file transfer and networking
        _source.Pair(phone);
        Tick(m);
        var e = Assert.Single(_sink.Take());
        Assert.Equal((BluetoothActions.Block, "remediated_confirmed"), (e.Decision, e.EnforcementStatus));
        Assert.Equal(phone.AllInstanceIds.OrderBy(x => x), _source.Disabled.OrderBy(x => x)); // both nodes, not just one
        Tick(m);
        Assert.Empty(_sink.Take());

        m.Apply(Policy(monitor: true));
        Tick(m);
        Assert.Equal("restored", Assert.Single(_sink.Take()).EnforcementStatus);
        Assert.Equal(phone.AllInstanceIds.OrderBy(x => x), _source.Enabled.OrderBy(x => x));
    }

    [Fact]
    public void An_input_node_windows_will_not_disable_falls_back_to_removing_the_pairing()
    {
        var m = Monitor();
        m.Apply(Policy(monitor: true, block: true));
        Tick(m);
        var phone = DualModePhoneMouse();
        var hid = phone.CompanionInstanceIds!.Single(id => id.Contains("00001124"));
        _source.NotDisableable.Add(hid); // CR_NOT_DISABLEABLE, as on real hardware
        _source.Pair(phone);
        Tick(m);
        var e = Assert.Single(_sink.Take());
        Assert.Equal((BluetoothActions.Block, "remediated_confirmed", "remove_pairing"), (e.Decision, e.EnforcementStatus, e.RemediationAction));
        Assert.Equal(new[] { phone.Address }, _source.Removed);
        Assert.Empty(_source.Snapshot().Devices);
        // the nodes disabled before the refusal were re-enabled first: Windows
        // does not take a disabled node away with the pairing
        var disabledFirst = phone.AllInstanceIds.Where(id => id != hid).ToList();
        Assert.Equal(disabledFirst.OrderBy(x => x), _source.Disabled.Where(id => id != hid).OrderBy(x => x));
        Assert.Equal(disabledFirst.OrderBy(x => x), _source.Enabled.OrderBy(x => x));
    }

    [Fact]
    public void A_node_left_enabled_after_remediation_is_disabled_again()
    {
        var m = Monitor();
        m.Apply(Policy(monitor: true, block: true));
        Tick(m);
        var phone = DualModePhoneMouse();
        _source.Pair(phone);
        Tick(m);
        _sink.Take();
        _source.EnableNode(phone.InstanceId!); // the Classic node comes back (by hand, or an older agent only disabled LE)
        Tick(m);
        Assert.Equal(2, _source.Disabled.Count(x => x == phone.InstanceId));
        Assert.True(_source.Snapshot().Devices.Single().IsDisabled);
    }

    [Fact]
    public void RemovePairing_IsVerified_AndTheRemovalIsReportedAsRemediation()
    {
        var m = Monitor();
        m.Apply(Policy(block: true, config: new(BlockedCategories: new() { "file_transfer" }, Remediation: "remove_pairing")));
        Tick(m);
        _source.Pair(Phone());
        Tick(m);
        var e = Assert.Single(_sink.Take());
        Assert.Equal(("remediated_confirmed", "remove_pairing"), (e.EnforcementStatus, e.RemediationAction));
        Assert.Equal(new[] { "D0B1C2D3E4F5" }, _source.Removed);
        Tick(m);
        var removed = Assert.Single(_sink.Take());
        Assert.Equal(("removed", "remediated_confirmed"), (removed.EventType, removed.EnforcementStatus));
    }

    [Fact]
    public void FailedOrUnverifiedRemediation_IsReported_AndBacksOff()
    {
        var phone = Phone();
        _source.FailDisable.Add(phone.InstanceId!);
        var m = Monitor();
        m.Apply(Policy(block: true, config: new(BlockedCategories: new() { "phone" })));
        Tick(m);
        _source.Pair(phone);
        Tick(m);
        var e = Assert.Single(_sink.Take());
        Assert.Equal("remediation_failed", e.EnforcementStatus);
        Assert.Contains(e.RiskFactors, f => f.Code == "enforcement:not_remediated");
        for (var i = 0; i < 10; i++) Tick(m); // retried a few times, then backed off -- not every poll
        var attempts = _source.Disabled.Count;
        Assert.InRange(attempts, 1, BluetoothDeviceMonitor.MaxAttemptsBeforeBackoff);
        _now = _now.AddHours(2);
        m.RescanOnce();
        Assert.Equal(attempts + 1, _source.Disabled.Count); // retried after the backoff period

        var other = Rec("AABBCCDDEEFF", name: "Speaker", cod: 0x240414, services: new[] { "110b", "1105" });
        _source.IgnoreRemove.Add("AABBCCDDEEFF");
        var m2 = new BluetoothDeviceMonitor(_source, _sink, new BluetoothStateStore(Path.Combine(_dir, "b")), NullLogger<BluetoothDeviceMonitor>.Instance,
            runThread: false, clock: () => _now);
        m2.Apply(Policy(block: true, config: new(BlockedCategories: new() { "file_transfer" }, Remediation: "remove_pairing")));
        _source.Pair(other);
        m2.RescanOnce();
        Assert.Contains(_sink.Take(), x => x.Device.Name == "Speaker" && x.EnforcementStatus == "remediation_unverified");
    }

    // FYP-1 Module 5: a "keyboard" that also offers OBEX / Serial / PAN.
    private static BluetoothDeviceRecord SpoofedKeyboard(string address = "B1B2C3D4E5F6") =>
        Rec(address, name: "Keyboard", cod: 0x002540, services: new[] { "1124", "1101", "1105" });

    [Fact]
    public void SpoofCheck_FlagsAnInputClassOfferingADataChannel_AndNothingElse()
    {
        var spoofed = Dev(SpoofedKeyboard());
        Assert.NotNull(spoofed.Spoof);
        Assert.Contains("declares keyboard", spoofed.Spoof);
        Assert.Contains("file_transfer (service:1105)", spoofed.Spoof);
        Assert.Contains("serial (service:1101)", spoofed.Spoof);
        Assert.False(spoofed.Protected); // loses the input protection

        // genuine devices are not flagged
        foreach (var r in new[] { Keyboard(), Mouse(), BleMouse(), Headphones(), Phone(), Band(), Serial() })
            Assert.Null(Dev(r).Spoof);
        // the Class of Device object-transfer bit on a keyboard counts too; so does HID-over-GATT with a serial GATT service
        Assert.NotNull(Dev(Rec("B1B2C3D4E5F7", name: "Kbd", cod: 0x102540, services: new[] { "1124" })).Spoof);
        Assert.NotNull(Dev(Rec("B1B2C3D4E5F8", BluetoothTransports.LowEnergy, "BLE kbd", services: new[] { "1812", "1101" })).Spoof);
    }

    [Fact]
    public void SpoofedDevice_IsBlockedByDefault_BeatsAnAllowedCategory_ButNotAnAllowRuleForThatDevice()
    {
        var d = Dev(SpoofedKeyboard());
        var decision = BluetoothPolicyEvaluator.Evaluate(Policy(monitor: true, config: new(AllowedCategories: new() { "keyboard" })), d);
        Assert.Equal((BluetoothActions.Block, BluetoothDecisionReasons.SpoofedDevice), (decision.Action, decision.Reason));
        Assert.Equal(BluetoothActions.Alert,
            BluetoothPolicyEvaluator.Evaluate(Policy(monitor: true, config: new(SpoofedDeviceAction: "alert")), d).Action);
        Assert.Equal(BluetoothActions.Block, // "allow" is not a valid spoofed action: falls back to block
            BluetoothPolicyEvaluator.Evaluate(Policy(monitor: true, config: new(SpoofedDeviceAction: "allow")), d).Action);
        Assert.Equal(BluetoothDecisionReasons.AllowedDeviceRule,
            BluetoothPolicyEvaluator.Evaluate(Policy(monitor: true, config: new(AllowedDevices: new() { d.DeviceKey })), d).Reason);

        var risk = BluetoothRiskScorer.Score(d, decision, Policy(monitor: true), BluetoothEnforcementStatuses.NotRequested, 0);
        var f = Assert.Single(risk.Factors, x => x.Code == "identity:class_mismatch");
        Assert.Equal(50, f.Points);
        Assert.True(f.Description.Length <= 160);
        Assert.Equal(risk.Score, risk.Factors.Sum(x => x.Points));
    }

    [Fact]
    public void SpoofedKeyboard_IsRemediated_UnderTheBlockPolicy_WhileARealKeyboardStaysProtected()
    {
        _source.Pair(SpoofedKeyboard());
        _source.Pair(Keyboard());
        var m = Monitor();
        m.Apply(Policy(block: true));
        Tick(m);
        var events = _sink.Take();
        var spoof = Assert.Single(events, e => e.DecisionReason == BluetoothDecisionReasons.SpoofedDevice);
        Assert.Equal(BluetoothActions.Block, spoof.Decision);
        Assert.False(spoof.Device.Protected);
        Assert.NotEqual("protected_input", spoof.EnforcementStatus);
        Assert.Single(_source.Disabled);
        Assert.DoesNotContain(events, e => e.Device.Name == "Keyboard" && e.Decision == BluetoothActions.Block && e.DecisionReason != BluetoothDecisionReasons.SpoofedDevice);
    }

    [Fact]
    public void InputDevices_AreNeverRemediated_EvenByAnExplicitRule()
    {
        _source.Pair(Keyboard());
        _source.Pair(BleMouse());
        var m = Monitor();
        m.Apply(Policy(block: true, config: new(BlockedDevices: new() { Dev(Keyboard()).DeviceKey, Dev(BleMouse()).DeviceKey })));
        Tick(m);
        var events = _sink.Take();
        Assert.Equal(2, events.Count);
        Assert.All(events, e => Assert.Equal((BluetoothActions.Block, "protected_input"), (e.Decision, e.EnforcementStatus)));
        Assert.Empty(_source.Disabled);
        Assert.Empty(_source.Removed);
    }

    [Fact]
    public void MonitoringOnly_ReportsWouldBlock_AndNeverActs()
    {
        _source.Pair(Phone());
        var m = Monitor();
        m.Apply(Policy(monitor: true, config: new(BlockedCategories: new() { "file_transfer" })));
        Tick(m);
        var e = Assert.Single(_sink.Take());
        Assert.Equal((true, "not_requested", "none"), (e.WouldBlock, e.EnforcementStatus, e.EnforcementStage));
        Assert.Empty(_source.Disabled);
        Assert.Empty(_source.Removed);
    }

    [Fact]
    public void UnknownIdentity_IsNeverRemediated_EvenWhenUnknownDevicesAreBlocked()
    {
        _source.Pair(Mystery());
        var m = Monitor();
        m.Apply(Policy(block: true, config: new(UnknownDeviceAction: "block")));
        Tick(m);
        var e = Assert.Single(_sink.Take());
        Assert.Equal((BluetoothActions.Block, "remediation_unsupported"), (e.Decision, e.EnforcementStatus));
        Assert.Empty(_source.Disabled);
    }

    [Fact]
    public void ApplyToPairedOff_ReportsTheNewDecision_WithoutActing()
    {
        _source.Pair(Phone());
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        Tick(m);
        _sink.Take();
        m.Apply(Policy(block: true, config: new(BlockedCategories: new() { "phone" }, ApplyToPairedDevices: false)));
        Tick(m);
        var e = Assert.Single(_sink.Take());
        Assert.Equal(("policy_applied", BluetoothActions.Block, "not_requested"), (e.EventType, e.Decision, e.EnforcementStatus));
        Assert.Empty(_source.Disabled);
    }

    [Fact]
    public void RepeatedViolations_RaiseRisk()
    {
        var m = Monitor();
        m.Apply(Policy(block: true, config: new(BlockedCategories: new() { "phone" }, Remediation: "remove_pairing")));
        Tick(m);
        var scores = new List<int>();
        for (var i = 0; i < 3; i++)
        {
            _source.Pair(Phone());
            Tick(m);
            scores.Add(_sink.Take().Single(e => e.EventType == "paired").RiskScore);
            Tick(m);
            _sink.Take();
        }
        Assert.True(scores[1] > scores[0] && scores[2] > scores[1], string.Join(",", scores));
    }

    [Fact]
    public void Events_CarryNoAddress_AreQueuedEncrypted_AndNotificationsAreOptional()
    {
        _source.SubscribeFails = true;
        _source.Pair(Phone());
        var queue = new BluetoothEventQueue(_dir, new DpapiSecureFileStore(new DpapiEncryptionService()));
        var m = new BluetoothDeviceMonitor(_source, queue, new BluetoothStateStore(_dir), NullLogger<BluetoothDeviceMonitor>.Instance, runThread: false, clock: () => _now);
        m.Apply(Policy(monitor: true));
        Assert.True(m.IsWatching);
        m.RescanOnce();
        Assert.Equal(1, queue.Count());
        var raw = File.ReadAllText(Path.Combine(_dir, "bluetooth-events-queue.jsonl"));
        Assert.DoesNotContain("phone", raw);
        var item = Assert.Single(queue.PeekBatch(10));
        var json = System.Text.Json.JsonSerializer.Serialize(item);
        Assert.DoesNotContain("D0B1C2D3E4F5", json);
        Assert.DoesNotContain("D0:B1:C2", json, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("BTHENUM", json);
        var stateFile = File.ReadAllText(Path.Combine(_dir, "bluetooth-devices.json"));
        Assert.DoesNotContain("BTHENUM", stateFile); // encrypted at rest
        m.Apply(BluetoothPolicySnapshot.Off);
        Assert.False(m.IsWatching);
    }
}
