using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;
using static EndpointDlp.Agent.Tests.UsbTestData;

namespace EndpointDlp.Agent.Tests;

// ------------------------------------------------------------------------------------------
// Identification and classification (pure)
// ------------------------------------------------------------------------------------------

public class UsbClassificationTests
{
    [Fact]
    public void FlashDrive_IdsSerialClassAndUsbStorStack()
    {
        var d = Device(FlashDrive());
        Assert.Equal(("0781", "5581", "0100"), (d.VendorId, d.ProductId, d.Revision));
        Assert.Equal(UsbSerialStatuses.DeviceReported, d.SerialStatus);
        Assert.Equal(UsbIdentifiers.SerialHash("0781", "5581", "4C530001230101117493"), d.SerialHash);
        Assert.Equal("…7493", d.SerialSuffix);
        Assert.Equal(UsbClasses.MassStorage, d.DeviceClass);
        Assert.Equal(UsbStorageDrivers.UsbStor, d.StorageDriver);
        Assert.False(d.Essential);
        Assert.Equal(UsbMetadataStatuses.Complete, d.MetadataStatus);
        Assert.StartsWith("dev-", d.DeviceKey);
        Assert.DoesNotContain("4C53", d.DeviceKey, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SerialHash_MatchesTheManagersFunction()
    {
        // Same vector as manager/server/test/usbSecurity.test.js (serialHash).
        Assert.Equal("52f7ed7350e4b281fc40219e3c900003", UsbIdentifiers.SerialHash("0781", "5581", "4C530001230101117493"));
        Assert.Equal("52f7ed7350e4b281fc40219e3c900003", UsbIdentifiers.SerialHash("0781", "5581", " 4c530001230101117493 "));
    }

    [Fact]
    public void UaspDrive_IsStorage_WithTheUaspStack()
    {
        var d = Device(FlashDrive(vid: "04E8", pid: "61F5", uas: true));
        Assert.Equal(UsbClasses.MassStorage, d.DeviceClass);
        Assert.Equal(UsbStorageDrivers.UaspStor, d.StorageDriver);
    }

    [Fact]
    public void GeneratedInstanceId_IsNotASerial()
    {
        var d = Device(FlashDrive(withSerial: false));
        Assert.Equal(UsbSerialStatuses.NotReported, d.SerialStatus);
        Assert.Null(d.SerialHash);
        Assert.Null(d.SerialSuffix);
    }

    [Fact]
    public void Keyboard_IsHidAndEssential_HubIsHubAndEssential()
    {
        var kb = Device(Keyboard());
        Assert.Equal(UsbClasses.Hid, kb.DeviceClass);
        Assert.Contains("input_device", kb.EssentialReasons);
        var hub = Device(Hub());
        Assert.True(hub.IsHub);
        Assert.Equal(UsbClasses.Hub, hub.DeviceClass);
        Assert.Contains("hub", hub.EssentialReasons);
    }

    [Fact]
    public void Composite_KeepsInterfacesApart_CommunicationAndStorage()
    {
        var d = Device(CompositeModem());
        Assert.True(d.IsComposite);
        Assert.Equal(UsbClasses.Composite, d.DeviceClass);
        Assert.Equal(new[] { 0, 1, 2 }, d.Interfaces.Select(i => i.Number!.Value));
        Assert.Equal(new[] { UsbClasses.Communication, UsbClasses.Communication, UsbClasses.MassStorage }, d.Interfaces.Select(i => i.Class));
        Assert.Equal(UsbStorageDrivers.UsbStor, d.Interfaces[2].StorageDriver);
        Assert.Equal(new[] { UsbClasses.Communication, UsbClasses.MassStorage }, d.Classes);
        Assert.False(d.Essential);
    }

    [Fact]
    public void MissingMetadata_IsExplicit_NotInventedFromTheName()
    {
        var d = Device(DescriptorFailure());
        Assert.Null(d.VendorId);
        Assert.Null(d.ProductId);
        Assert.Equal(UsbClasses.Unknown, d.DeviceClass);
        Assert.Equal(UsbMetadataStatuses.Unavailable, d.MetadataStatus);
        Assert.NotEmpty(d.MetadataErrors);
        // A storage-sounding name is not evidence.
        var named = Device(new List<UsbDeviceNode> { Node(@"USB\VID_ABCD&PID_0001\5&1&0&7", RootHub, new[] { @"USB\VID_ABCD&PID_0001" }, name: "USB Flash Disk") });
        Assert.Equal(UsbClasses.Unknown, named.DeviceClass);
        Assert.Null(named.StorageDriver);
    }

    [Fact]
    public void SystemDisk_IsEssential_AndAnUnknownCheckIsFlagged()
    {
        var nodes = FlashDrive();
        var withSystemDisk = Device(nodes, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { nodes[1].InstanceId });
        Assert.True(withSystemDisk.IsSystemDisk);
        Assert.Contains("system_disk", withSystemDisk.EssentialReasons);
        var unknown = UsbDeviceClassifier.Build(new UsbTreeSnapshot(Root().Concat(FlashDrive()).ToList(), null)).Single(d => d.StorageDriver is not null);
        Assert.True(unknown.SystemDiskUnknown);
    }

    [Fact]
    public void DeviceStrings_AreSanitizedAndBounded()
    {
        Assert.Equal("Evil Name", UsbIdentifiers.Sanitize("Evil\u0007 Name\r\n", 64));
        Assert.Equal(128, UsbIdentifiers.Sanitize(new string('x', 1000), 128)!.Length);
        Assert.Null(UsbIdentifiers.Sanitize("\u0000\u0001", 10));
    }

    [Fact]
    public void Rules_NormalizeAndMatchOnlyOnRealIdentifiers()
    {
        Assert.Equal("0781:5581", UsbDeviceRule.Normalize(" 0781:5581 "));
        Assert.Null(UsbDeviceRule.Normalize("0781:*"));
        Assert.Null(UsbDeviceRule.Normalize("SanDisk"));
        var d = Device(FlashDrive());
        var serialRule = $"0781:5581:sn-{d.SerialHash}";
        Assert.True(UsbDeviceRule.Matches("0781", d));
        Assert.True(UsbDeviceRule.Matches("0781:5581", d));
        Assert.True(UsbDeviceRule.Matches(serialRule, d));
        Assert.True(UsbDeviceRule.Matches(d.DeviceKey, d));
        Assert.False(UsbDeviceRule.Matches("0781:5582", d));
        // The same serial rule never matches a device without a reported serial.
        var noSerial = Device(FlashDrive(withSerial: false));
        Assert.False(UsbDeviceRule.Matches(serialRule, noSerial));
        Assert.True(UsbDeviceRule.Matches("0781:5581", noSerial));
        // Vendor rules never match a device with no vendor id.
        Assert.False(UsbDeviceRule.Matches("0000", Device(DescriptorFailure())));
    }
}

// ------------------------------------------------------------------------------------------
// Policy evaluation and enforcement planning (pure)
// ------------------------------------------------------------------------------------------

public class UsbPolicyTests
{
    private static UsbPolicySnapshot Block(UsbConfig c) => Policy(block: true, config: c);

    [Fact]
    public void Precedence_DeviceBlock_Then_DeviceAllow_Then_ClassBlock_Then_ClassAllow()
    {
        var d = Device(FlashDrive());
        var both = Block(new UsbConfig(BlockedDevices: new() { "0781" }, AllowedDevices: new() { "0781:5581" }));
        Assert.Equal((UsbActions.Block, UsbDecisionReasons.BlockedDeviceRule, "0781"),
            (UsbPolicyEvaluator.Evaluate(both, d).Action, UsbPolicyEvaluator.Evaluate(both, d).Reason, UsbPolicyEvaluator.Evaluate(both, d).MatchedRule));
        // An approved device beats a storage class block.
        var approved = Block(new UsbConfig(AllowedDevices: new() { $"0781:5581:sn-{d.SerialHash}" }, BlockedClasses: new() { "mass_storage" }));
        Assert.Equal(UsbDecisionReasons.AllowedDeviceRule, UsbPolicyEvaluator.Evaluate(approved, d).Reason);
        // Another drive of the same model (different serial) is still blocked by class.
        var other = Device(FlashDrive(serial: "AA00000000000001"));
        Assert.Equal((UsbActions.Block, UsbDecisionReasons.BlockedClass), (UsbPolicyEvaluator.Evaluate(approved, other).Action, UsbPolicyEvaluator.Evaluate(approved, other).Reason));
        // Class block beats class allow.
        var classes = Block(new UsbConfig(BlockedClasses: new() { "mass_storage" }, AllowedClasses: new() { "mass_storage" }));
        Assert.Equal(UsbDecisionReasons.BlockedClass, UsbPolicyEvaluator.Evaluate(classes, d).Reason);
    }

    [Fact]
    public void UnknownDevice_IsNeverAutomaticallySafe_DefaultAlert_ConfigurableBlock()
    {
        var d = Device(DescriptorFailure());
        Assert.Equal((UsbActions.Alert, UsbDecisionReasons.UnknownDevice), Pair(UsbPolicyEvaluator.Evaluate(Policy(monitor: true), d)));
        Assert.Equal(UsbActions.Block, UsbPolicyEvaluator.Evaluate(Block(new UsbConfig(UnknownDeviceAction: "block")), d).Action);
        // An allow-all-vendors style rule can't cover a device with no ids.
        Assert.Equal(UsbActions.Alert, UsbPolicyEvaluator.Evaluate(Block(new UsbConfig(AllowedDevices: new() { "0000" })), d).Action);
        // A known device with no rule is allowed by default.
        Assert.Equal(UsbDecisionReasons.DefaultAllow, UsbPolicyEvaluator.Evaluate(Policy(monitor: true), Device(Keyboard())).Reason);
    }

    [Fact]
    public void ProtectedClasses_CannotBeBlockedByClass()
    {
        var s = UsbSecuritySettings.From(new UsbConfig(BlockedClasses: new() { "hid", "hub", "wireless_controller", "mass_storage", "bogus" }), null);
        Assert.Equal(new[] { "mass_storage" }, s.BlockedClasses);
        Assert.Equal(UsbActions.Allow, UsbPolicyEvaluator.Evaluate(Block(new UsbConfig(BlockedClasses: new() { "hid" })), Device(Keyboard())).Action);
    }

    [Fact]
    public void StoragePolicy_DisablesOnlyTheStorageInterface_OfAComposite()
    {
        var d = Device(CompositeModem());
        var decision = UsbPolicyEvaluator.Evaluate(Block(new UsbConfig(BlockedClasses: new() { "mass_storage" })), d);
        Assert.Equal(UsbActions.Block, decision.Action);
        var plan = UsbEnforcementPlanner.Plan(d, decision);
        Assert.Equal(UsbEnforcementScopes.Interfaces, plan.Scope);
        Assert.Equal(new[] { d.Interfaces[2].InstanceId }, plan.Targets);
        Assert.DoesNotContain(d.InstanceId, plan.Targets);
    }

    [Fact]
    public void WholeCompositeBlock_UsesTheDeviceNode_OnlyWhenNothingIsEssential()
    {
        var modem = Device(CompositeModem());
        var plan = UsbEnforcementPlanner.Plan(modem, UsbPolicyEvaluator.Evaluate(Block(new UsbConfig(BlockedDevices: new() { "12d1:1506" })), modem));
        Assert.Equal((UsbEnforcementScopes.Device, modem.InstanceId), (plan.Scope, plan.Targets.Single()));

        var kb = Device(KeyboardWithStorage());
        var kbPlan = UsbEnforcementPlanner.Plan(kb, UsbPolicyEvaluator.Evaluate(Block(new UsbConfig(BlockedDevices: new() { "1532:0203" })), kb));
        Assert.Equal(UsbEnforcementScopes.Partial, kbPlan.Scope);
        Assert.Equal(new[] { kb.Interfaces[1].InstanceId }, kbPlan.Targets); // storage only; the keyboard keeps working
        Assert.Contains("essential", kbPlan.Detail);
    }

    [Fact]
    public void EssentialDevices_AreNeverPlannedForDisable()
    {
        var everything = Block(new UsbConfig(BlockedDevices: new() { "046d", "05e3", "0781" }, UnknownDeviceAction: "block"));
        foreach (var d in new[] { Device(Keyboard()), Device(Hub()) })
        {
            var decision = UsbPolicyEvaluator.Evaluate(everything, d);
            Assert.Equal(UsbActions.Block, decision.Action); // decided and reported...
            var plan = UsbEnforcementPlanner.Plan(d, decision);
            Assert.Empty(plan.Targets);                      // ...but never disabled
            Assert.Equal(UsbEnforcementStatuses.ProtectedEssential, plan.RefusedStatus);
        }
        var drive = FlashDrive();
        var systemDrive = Device(drive, new HashSet<string>(StringComparer.OrdinalIgnoreCase) { drive[1].InstanceId });
        Assert.Equal(UsbEnforcementStatuses.ProtectedEssential, UsbEnforcementPlanner.Plan(systemDrive, UsbPolicyEvaluator.Evaluate(everything, systemDrive)).RefusedStatus);
        var unchecked_ = UsbDeviceClassifier.Build(new UsbTreeSnapshot(Root().Concat(FlashDrive()).ToList(), null)).Single(d => d.StorageDriver is not null);
        Assert.Equal(UsbEnforcementStatuses.Unsupported, UsbEnforcementPlanner.Plan(unchecked_, UsbPolicyEvaluator.Evaluate(everything, unchecked_)).RefusedStatus);
    }

    [Fact]
    public void Legacy_BlocksUsbStorOnly_AndIsNotPlannedPerDevice()
    {
        var legacy = Policy(legacy: true);
        var usbstor = Device(FlashDrive());
        var uasp = Device(FlashDrive(vid: "04E8", pid: "61F5", uas: true));
        var d1 = UsbPolicyEvaluator.Evaluate(legacy, usbstor);
        Assert.Equal((UsbActions.Block, UsbDecisionReasons.LegacyUsbStor), Pair(d1));
        Assert.Empty(UsbEnforcementPlanner.Plan(usbstor, d1).Targets); // the driver switch does it
        Assert.Equal(UsbActions.Allow, UsbPolicyEvaluator.Evaluate(legacy, uasp).Action);
        Assert.True(legacy.WatchingActive);
        Assert.False(legacy.EnforcementActive);
    }

    [Fact]
    public void ChargingAndMountStatus_AreReportedHonestly()
    {
        Assert.Equal("data_disabled_port_power_unchanged_charging_not_guaranteed", UsbEnforcementPlanner.ChargingStatus(UsbEnforcementStatuses.DisabledConfirmed));
        Assert.Equal("not_affected", UsbEnforcementPlanner.ChargingStatus(UsbEnforcementStatuses.NotRequested));
        var drive = Device(FlashDrive());
        Assert.Equal("disabled_after_arrival_volume_may_have_mounted_briefly", UsbEnforcementPlanner.MountPrevention(drive, UsbEnforcementStatuses.DisabledConfirmed, atArrival: true));
        Assert.Equal("disabled_while_connected_volume_dismounted", UsbEnforcementPlanner.MountPrevention(drive, UsbEnforcementStatuses.DisabledConfirmed, atArrival: false));
        Assert.Equal("pre_enumeration_driver_block", UsbEnforcementPlanner.MountPrevention(drive, UsbEnforcementStatuses.LegacyDriverDisabled, atArrival: true));
        Assert.Equal("not_storage", UsbEnforcementPlanner.MountPrevention(Device(Keyboard()), UsbEnforcementStatuses.NotRequested, atArrival: true));
    }

    private static (string, string) Pair(UsbDecision d) => (d.Action, d.Reason);
}

// ------------------------------------------------------------------------------------------
// Monitor: lifecycle, events, enforcement, reconciliation
// ------------------------------------------------------------------------------------------

public sealed class UsbMonitorTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisUsbTests_" + Guid.NewGuid());
    private readonly FakeUsbDeviceSource _source = new();
    private readonly UsbListSink _sink = new();
    private bool _legacyDriverOff;

    public UsbMonitorTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { /* best effort */ }
    }

    private UsbDeviceMonitor Monitor() =>
        new(_source, _sink, new UsbDisabledDeviceStore(_dir), () => _legacyDriverOff, NullLogger<UsbDeviceMonitor>.Instance, runThread: false);

    private static UsbConfig BlockStorage => new(BlockedClasses: new() { "mass_storage" });

    [Fact]
    public void DevicesPresentAtStart_AreDiscovered_ArrivalsConnected_RemovalsRemoved()
    {
        _source.Plug(Keyboard());
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        m.RescanOnce();
        var first = _sink.Take();
        Assert.Equal(new[] { UsbEventTypes.Discovered, UsbEventTypes.Discovered }, first.Select(e => e.EventType)); // root hub + keyboard

        var drive = FlashDrive();
        _source.Plug(drive);
        m.RescanOnce();
        var arrival = Assert.Single(_sink.Take());
        Assert.Equal((UsbEventTypes.Connected, UsbClasses.MassStorage), (arrival.EventType, arrival.Device.DeviceClass));

        _source.Unplug(drive[0].InstanceId);
        m.RescanOnce();
        var removal = Assert.Single(_sink.Take());
        Assert.Equal((UsbEventTypes.Removed, arrival.ConnectionId, arrival.DeviceKey), (removal.EventType, removal.ConnectionId, removal.DeviceKey));
    }

    [Fact]
    public void DuplicateNotifications_ProduceNoEvents_ReconnectGetsANewConnection()
    {
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        _source.Notify!(); // subscribed
        m.RescanOnce();
        _sink.Take();
        var drive = FlashDrive();
        _source.Plug(drive);
        m.RescanOnce();
        var first = Assert.Single(_sink.Take());
        for (var i = 0; i < 3; i++) { _source.Notify?.Invoke(); m.RescanOnce(); }
        Assert.Empty(_sink.Take());

        _source.Unplug(drive[0].InstanceId);
        m.RescanOnce();
        _source.Plug(drive);
        m.RescanOnce();
        var events = _sink.Take();
        Assert.Equal(new[] { UsbEventTypes.Removed, UsbEventTypes.Connected }, events.Select(e => e.EventType));
        Assert.NotEqual(first.ConnectionId, events[1].ConnectionId);
        Assert.Equal(first.DeviceKey, events[1].DeviceKey);
        Assert.Equal(4, new[] { first }.Concat(events).Select(e => e.EventId).Append(Guid.NewGuid().ToString()).Distinct().Count());
    }

    [Fact]
    public void Blocking_DisablesAMatchingDrive_AndConfirmsIt_WithoutTouchingTheKeyboard()
    {
        _source.Plug(Keyboard());
        var m = Monitor();
        m.Apply(Policy(block: true, config: BlockStorage));
        m.RescanOnce();
        _sink.Take();
        var drive = FlashDrive();
        _source.Plug(drive);
        m.RescanOnce();
        var e = Assert.Single(_sink.Take());
        Assert.Equal((UsbActions.Block, UsbEnforcementStatuses.DisabledConfirmed, UsbEnforcementScopes.Device), (e.Decision, e.EnforcementStatus, e.EnforcementScope));
        Assert.False(e.WouldBlock);
        Assert.Equal("disabled_after_arrival_volume_may_have_mounted_briefly", e.MountPrevention);
        Assert.Equal(new[] { drive[0].InstanceId }, _source.Disabled);
        Assert.True(_source.Status(drive[0].InstanceId).Disabled);
    }

    [Fact]
    public void Blocking_ADriveReplugged_BetweenScans_AndBackEnabled_IsBlockedAgain()
    {
        // A disabled drive sends no removal notice, so an unplug and replug can
        // fall between two scans; Windows may bring it back enabled.
        var m = Monitor();
        m.Apply(Policy(block: true, config: BlockStorage));
        m.RescanOnce();
        _sink.Take();
        var drive = FlashDrive();
        _source.Plug(drive);
        m.RescanOnce();
        var first = Assert.Single(_sink.Take());
        Assert.Equal(UsbEnforcementStatuses.DisabledConfirmed, first.EnforcementStatus);

        _source.Unplug(drive[0].InstanceId);
        _source.Plug(drive); // the same drive, enabled again, no scan in between
        Assert.False(_source.Status(drive[0].InstanceId).Disabled);
        m.RescanOnce();

        var events = _sink.Take();
        Assert.Equal(new[] { UsbEventTypes.Removed, UsbEventTypes.Connected }, events.Select(e => e.EventType));
        Assert.Equal(UsbEnforcementStatuses.DisabledConfirmed, events[1].EnforcementStatus);
        Assert.NotEqual(first.ConnectionId, events[1].ConnectionId);
        Assert.True(_source.Status(drive[0].InstanceId).Disabled);
        Assert.Equal(2, _source.Disabled.Count);

        // Still disabled on the next scan: nothing more happens.
        m.RescanOnce();
        Assert.Empty(_sink.Take());
    }

    [Fact]
    public void MonitoringOnly_ReportsWouldBlock_AndDisablesNothing()
    {
        _source.Plug(FlashDrive());
        var m = Monitor();
        m.Apply(Policy(monitor: true, config: BlockStorage));
        m.RescanOnce();
        var e = _sink.Take().Single(x => x.Device.DeviceClass == UsbClasses.MassStorage);
        Assert.Equal((UsbActions.Block, true, UsbEnforcementStatuses.NotRequested), (e.Decision, e.WouldBlock, e.EnforcementStatus));
        Assert.Empty(_source.Disabled);
        Assert.Equal(UsbPolicyTypes.MonitorUsbDevices, e.PolicySource);
    }

    [Fact]
    public void FailedAndUnconfirmedDisables_AreReportedAsSuch()
    {
        var a = FlashDrive();
        var b = FlashDrive(serial: "BB00000000000002", pid: "5582");
        _source.FailDisable.Add(a[0].InstanceId);
        _source.IgnoreDisable.Add(b[0].InstanceId);
        _source.Plug(a);
        _source.Plug(b);
        var m = Monitor();
        m.Apply(Policy(block: true, config: BlockStorage));
        m.RescanOnce();
        var events = _sink.Take().Where(e => e.Device.DeviceClass == UsbClasses.MassStorage).ToDictionary(e => e.Device.ProductId!);
        Assert.Equal(UsbEnforcementStatuses.DisableFailed, events["5581"].EnforcementStatus);
        Assert.Contains("in use", events["5581"].EnforcementDetail);
        Assert.Equal("not_affected", events["5581"].ChargingStatus);
        Assert.Equal(UsbEnforcementStatuses.DisableUnconfirmed, events["5582"].EnforcementStatus);
    }

    [Fact]
    public void PolicyChange_AppliesToConnectedDevices_AndRemovingItReEnablesOnlyAgentDisabledDevices()
    {
        var drive = FlashDrive();
        var handDisabled = FlashDrive(serial: "CC00000000000003", pid: "5583");
        _source.Plug(drive);
        _source.Plug(handDisabled);
        _source.Disable(handDisabled[0].InstanceId); // disabled by an admin in Device Manager, not by us
        _source.Disabled.Clear();
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        m.RescanOnce();
        _sink.Take();

        m.Apply(Policy(monitor: true, block: true, config: new UsbConfig(BlockedDevices: new() { "0781:5581" })));
        m.RescanOnce();
        var applied = Assert.Single(_sink.Take());
        Assert.Equal((UsbEventTypes.PolicyApplied, UsbEnforcementStatuses.DisabledConfirmed), (applied.EventType, applied.EnforcementStatus));
        Assert.Equal("disabled_while_connected_volume_dismounted", applied.MountPrevention);

        m.Apply(Policy(monitor: true));
        m.RescanOnce();
        var restored = Assert.Single(_sink.Take());
        Assert.Equal(UsbEnforcementStatuses.Restored, restored.EnforcementStatus);
        Assert.Equal(new[] { drive[0].InstanceId }, _source.Enabled);
        Assert.True(_source.Status(handDisabled[0].InstanceId).Disabled); // left alone
    }

    [Fact]
    public void ApplyToConnectedDevicesOff_ReportsButWaitsForTheNextConnect()
    {
        _source.Plug(FlashDrive());
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        m.RescanOnce();
        _sink.Take();
        m.Apply(Policy(block: true, config: new UsbConfig(BlockedClasses: new() { "mass_storage" }, ApplyToConnectedDevices: false)));
        m.RescanOnce();
        var e = Assert.Single(_sink.Take());
        Assert.Equal((UsbActions.Block, UsbEnforcementStatuses.NotRequested), (e.Decision, e.EnforcementStatus));
        Assert.Empty(_source.Disabled);
    }

    [Fact]
    public void RestartReconciles_FromThePersistedAgentDisabledList()
    {
        var drive = FlashDrive();
        _source.Plug(drive);
        var m1 = Monitor();
        m1.Apply(Policy(block: true, config: BlockStorage));
        m1.RescanOnce();
        Assert.True(_source.Status(drive[0].InstanceId).Disabled);

        // New process, the block policy has since been removed: the device
        // the previous run disabled is re-enabled even before monitoring.
        var m2 = Monitor();
        var result = m2.Apply(Policy());
        Assert.False(m2.IsWatching);
        Assert.Contains("restored", result.Detail, StringComparison.OrdinalIgnoreCase);
        Assert.False(_source.Status(drive[0].InstanceId).Disabled);
        Assert.Empty(new UsbDisabledDeviceStore(_dir).Load());
    }

    [Fact]
    public void Legacy_ReportsDriverBlock_ForUsbStor_AndNotCovered_ForUasp()
    {
        _legacyDriverOff = true;
        _source.Plug(FlashDrive());
        _source.Plug(FlashDrive(vid: "04E8", pid: "61F5", uas: true));
        var m = Monitor();
        m.Apply(Policy(legacy: true));
        Assert.True(m.IsWatching); // monitoring runs with the legacy policy too
        m.RescanOnce();
        var events = _sink.Take().Where(e => e.Device.StorageDriver is not null).ToDictionary(e => e.Device.StorageDriver!);
        Assert.Equal((UsbEnforcementStatuses.LegacyDriverDisabled, UsbEnforcementScopes.DriverWide, "pre_enumeration_driver_block"),
            (events["usbstor"].EnforcementStatus, events["usbstor"].EnforcementScope, events["usbstor"].MountPrevention));
        Assert.Equal(UsbEnforcementStatuses.LegacyNotCovered, events["uaspstor"].EnforcementStatus);
        Assert.Contains("uaspstor", events["uaspstor"].EnforcementDetail);
        Assert.Empty(_source.Disabled); // legacy never disables devices one by one
    }

    [Fact]
    public void UaspStorage_IsBlockedPerDevice_WhenTheStorageClassIsBlocked()
    {
        var uasp = FlashDrive(vid: "04E8", pid: "61F5", uas: true);
        _source.Plug(uasp);
        var m = Monitor();
        m.Apply(Policy(block: true, config: BlockStorage));
        m.RescanOnce();
        var e = _sink.Take().Single(x => x.Device.StorageDriver == UsbStorageDrivers.UaspStor);
        Assert.Equal(UsbEnforcementStatuses.DisabledConfirmed, e.EnforcementStatus);
        Assert.Equal(new[] { uasp[0].InstanceId }, _source.Disabled);
    }

    [Fact]
    public void EssentialDevice_DecidedBlock_IsReportedProtected_NeverDisabled()
    {
        _source.Plug(Keyboard());
        _source.Plug(Hub());
        var m = Monitor();
        m.Apply(Policy(block: true, config: new UsbConfig(BlockedDevices: new() { "046d", "05e3" })));
        m.RescanOnce();
        var blocked = _sink.Take().Where(e => e.Decision == UsbActions.Block).ToList();
        Assert.Equal(2, blocked.Count);
        Assert.All(blocked, e => Assert.Equal(UsbEnforcementStatuses.ProtectedEssential, e.EnforcementStatus));
        Assert.All(blocked, e => Assert.True(e.Device.Essential));
        Assert.Empty(_source.Disabled);
    }

    [Fact]
    public void NotificationsUnavailable_MonitoringStillWorks_ByRescan()
    {
        _source.SubscribeFails = true;
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        _source.Plug(FlashDrive());
        m.RescanOnce();
        Assert.Contains(_sink.Take(), e => e.Device.DeviceClass == UsbClasses.MassStorage);
    }

    [Fact]
    public void MetadataChanges_AreReported_OnceEach()
    {
        var drive = FlashDrive();
        _source.Plug(new List<UsbDeviceNode> { drive[0] }); // the disk child hasn't enumerated yet
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        m.RescanOnce();
        _sink.Take();
        _source.Plug(new List<UsbDeviceNode> { drive[1] });
        m.RescanOnce();
        m.RescanOnce();
        Assert.Empty(_sink.Take()); // storage driver was already known from the device node
        _source.Nodes[_source.Nodes.FindIndex(n => n.InstanceId == drive[0].InstanceId)] = drive[0] with { FriendlyName = "Renamed" };
        m.RescanOnce();
        var e = Assert.Single(_sink.Take());
        Assert.Equal(UsbEventTypes.MetadataUpdated, e.EventType);
    }

    [Fact]
    public void Events_CarryNoRawSerialOrInstancePath()
    {
        var drive = FlashDrive();
        _source.Plug(drive);
        var m = Monitor();
        m.Apply(Policy(monitor: true));
        m.RescanOnce();
        var json = System.Text.Json.JsonSerializer.Serialize(_sink.Take());
        Assert.DoesNotContain("4C530001230101117493", json);
        Assert.DoesNotContain(@"USB\\VID_0781", json);
        Assert.DoesNotContain("USBSTOR\\\\Disk", json);
        Assert.Contains("7493", json); // only the last four characters of the serial leave the device
    }

    [Fact]
    public void MonitoringIsIndependentOfThePrintSpoolerAndOfBlocking()
    {
        // Nothing here touches printing; monitoring starts with either policy.
        var m = Monitor();
        Assert.True(m.Apply(Policy(monitor: true)).Success);
        Assert.True(m.IsWatching);
        Assert.False(Policy(monitor: true).EnforcementActive);
        m.Apply(UsbPolicySnapshot.Off);
        Assert.False(m.IsWatching);
    }
}

public sealed class UsbEventQueueTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisUsbQueue_" + Guid.NewGuid());

    public UsbEventQueueTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { /* best effort */ }
    }

    [Fact]
    public void Events_AreEncryptedAtRest_AndRoundTrip()
    {
        var source = new FakeUsbDeviceSource();
        source.Plug(FlashDrive());
        var queue = new UsbEventQueue(_dir, new DpapiSecureFileStore(new DpapiEncryptionService()));
        var m = new UsbDeviceMonitor(source, queue, new UsbDisabledDeviceStore(_dir), () => false, NullLogger<UsbDeviceMonitor>.Instance, runThread: false);
        m.Apply(Policy(monitor: true));
        m.RescanOnce();
        Assert.Equal(2, queue.Count());
        var raw = File.ReadAllText(Path.Combine(_dir, "usb-events-queue.jsonl"));
        Assert.DoesNotContain("mass_storage", raw);
        Assert.DoesNotContain("7493", raw);
        var batch = queue.PeekBatch(10);
        Assert.Equal(2, batch.Count);
        Assert.Contains(batch, e => e.Device.SerialSuffix == "…7493");
        queue.RemoveFlushed(2);
        Assert.Equal(0, queue.Count());
    }
}
