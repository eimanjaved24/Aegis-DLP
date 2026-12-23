using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;

namespace EndpointDlp.Agent.Tests;

// Device records shaped like what WindowsBluetoothDeviceSource reads
// (Class of Device values and service UUIDs as real devices report them),
// and a fake source that applies disable / remove-pairing to that list.
internal static class BtData
{
    public static string Uuid(string shortId) => $"0000{shortId}-0000-1000-8000-00805f9b34fb";

    public static BluetoothDeviceRecord Rec(string? address, string transport = BluetoothTransports.Classic, string? name = "Device", uint? cod = null,
        string[]? services = null, bool? connected = false, string? vendor = null, string? vendorSource = null, string? product = null, bool node = true) =>
        new(node ? $@"{(transport == BluetoothTransports.LowEnergy ? "BTHLE" : "BTHENUM")}\DEV_{address ?? "UNKNOWN"}\7&1a2b3c4d&0&BLUETOOTHDEVICE_{address}" : null,
            BluetoothIdentifiers.NormalizeAddress(address), transport, name, cod, (services ?? Array.Empty<string>()).Select(Uuid).ToList(),
            vendor, vendorSource, product, true, transport == BluetoothTransports.LowEnergy ? null : connected, false,
            new[] { "device_tree", "bluetooth_api" }, Array.Empty<string>());

    // Headphones: CoD 0x240418 (audio/video, headphones; audio + rendering services), A2DP sink + AVRCP.
    public static BluetoothDeviceRecord Headphones(string address = "A0B1C2D3E4F5", bool connected = false) =>
        Rec(address, name: "Headphones", cod: 0x240418, services: new[] { "110b", "110c", "110e" }, connected: connected);

    // Keyboard: CoD 0x002540 (peripheral, keyboard; limited discoverable), HID.
    public static BluetoothDeviceRecord Keyboard(string address = "B0B1C2D3E4F5") =>
        Rec(address, name: "Keyboard", cod: 0x002540, services: new[] { "1124" }, vendor: "046d", vendorSource: "usb_if", product: "b342");

    // Mouse: CoD 0x002580 (peripheral, pointing).
    public static BluetoothDeviceRecord Mouse(string address = "C0B1C2D3E4F5") => Rec(address, name: "Mouse", cod: 0x002580, services: new[] { "1124" });

    // Phone: CoD 0x5a020c (phone, smartphone; telephony, object transfer, networking...), OPP, HFP AG, PBAP, PAN NAP.
    public static BluetoothDeviceRecord Phone(string address = "D0B1C2D3E4F5") =>
        Rec(address, name: "Phone", cod: 0x5a020c, services: new[] { "1105", "111f", "112f", "1116" }, vendor: "004c", vendorSource: "bluetooth_sig", product: "7111");

    // BLE fitness band: heart rate + battery, no Class of Device, LE connection unknown.
    public static BluetoothDeviceRecord Band(string address = "E0B1C2D3E4F5") =>
        Rec(address, BluetoothTransports.LowEnergy, "Band", services: new[] { "180d", "180f" });

    // BLE mouse: HID over GATT.
    public static BluetoothDeviceRecord BleMouse(string address = "F0B1C2D3E4F5") =>
        Rec(address, BluetoothTransports.LowEnergy, "BLE Mouse", services: new[] { "1812", "180f" });

    // Serial adapter (SPP) with an uncategorised CoD.
    public static BluetoothDeviceRecord Serial(string address = "101112131415") => Rec(address, name: "HC-05", cod: 0x001f00, services: new[] { "1101" });

    // Nothing to classify by, and no address.
    public static BluetoothDeviceRecord Mystery() => Rec(null, BluetoothTransports.Unknown, "Mystery", node: true);

    public static BluetoothPolicySnapshot Policy(bool monitor = false, bool block = false, BluetoothConfig? config = null) =>
        BluetoothPolicySnapshot.FromPolicies(new List<PolicyItem>
        {
            new("11111111-1111-1111-1111-111111111111", BluetoothPolicyTypes.MonitorBluetoothDevices, monitor, "2026-10-11T00:00:00Z", BluetoothConfig: monitor ? config : null),
            new("22222222-2222-2222-2222-222222222222", BluetoothPolicyTypes.BlockBluetoothDevices, block, "2026-10-11T00:00:00Z", BluetoothConfig: block ? config : null),
        }, "bt-hash-1");

    public static BluetoothDevice Dev(BluetoothDeviceRecord r) => BluetoothClassifier.Build(r);
}

internal sealed class FakeBluetoothDeviceSource : IBluetoothDeviceSource
{
    private readonly object _lock = new();
    public List<BluetoothDeviceRecord> Devices = new();
    public bool Fail;
    public bool SubscribeFails;
    public Action? Notify;
    public readonly HashSet<string> FailDisable = new(StringComparer.OrdinalIgnoreCase);
    public readonly HashSet<string> NotDisableable = new(StringComparer.OrdinalIgnoreCase);
    public readonly HashSet<string> IgnoreRemove = new(StringComparer.OrdinalIgnoreCase);
    public readonly List<string> Disabled = new();
    public readonly List<string> Enabled = new();
    public readonly List<string> Removed = new();

    public void Pair(BluetoothDeviceRecord r) { lock (_lock) Devices.Add(r); }
    public void Unpair(string address) { lock (_lock) Devices.RemoveAll(d => d.Address == address); }
    public void Set(string address, Func<BluetoothDeviceRecord, BluetoothDeviceRecord> f)
    {
        lock (_lock)
        {
            var i = Devices.FindIndex(d => d.Address == address);
            Devices[i] = f(Devices[i]);
        }
    }

    public BluetoothSnapshot Snapshot()
    {
        lock (_lock) return Fail ? new BluetoothSnapshot(Array.Empty<BluetoothDeviceRecord>(), true, "enumeration failed") : new BluetoothSnapshot(Devices.ToList(), true);
    }

    public IDisposable? Subscribe(Action changed, out string? error)
    {
        if (SubscribeFails) { error = "unavailable"; return null; }
        error = null;
        Notify = changed;
        return new Unsub(this);
    }

    private sealed class Unsub(FakeBluetoothDeviceSource s) : IDisposable
    {
        public void Dispose() => s.Notify = null;
    }

    public BluetoothControlResult DisableNode(string instanceId)
    {
        lock (_lock)
        {
            Disabled.Add(instanceId);
            if (FailDisable.Contains(instanceId)) return new(false, "access denied: the agent service must run as LocalSystem / administrator");
            if (NotDisableable.Contains(instanceId)) return new(false, BluetoothControlDetails.NotDisableable);
            SetDisabled(instanceId, true);
            return new(true, "disabled");
        }
    }

    public BluetoothControlResult EnableNode(string instanceId)
    {
        lock (_lock)
        {
            Enabled.Add(instanceId);
            SetDisabled(instanceId, false);
            return new(true, "enabled");
        }
    }

    public (bool Present, bool Disabled) NodeStatus(string instanceId)
    {
        lock (_lock)
        {
            var d = Devices.FirstOrDefault(x => x.InstanceId == instanceId);
            if (d is not null) return (true, CompanionsOf(d).Count == 0 ? d.IsDisabled : PrimaryDisabled.Contains(instanceId));
            if (Devices.Any(x => x.CompanionInstanceIds?.Contains(instanceId) == true)) return (true, CompanionDisabled.Contains(instanceId));
            return (false, false);
        }
    }

    public BluetoothControlResult RemovePairing(string address)
    {
        lock (_lock)
        {
            Removed.Add(address);
            if (!IgnoreRemove.Contains(address)) Devices.RemoveAll(d => d.Address == address);
            return new(true, "pairing removed");
        }
    }

    // Dual-mode devices (CompanionInstanceIds set): each node has its own
    // state, and the record's IsDisabled is true only when all are disabled,
    // as WindowsBluetoothDeviceSource reports it.
    public readonly HashSet<string> PrimaryDisabled = new(StringComparer.OrdinalIgnoreCase);
    public readonly HashSet<string> CompanionDisabled = new(StringComparer.OrdinalIgnoreCase);
    private static IReadOnlyList<string> CompanionsOf(BluetoothDeviceRecord d) => d.CompanionInstanceIds ?? Array.Empty<string>();

    private void SetDisabled(string id, bool disabled)
    {
        var i = Devices.FindIndex(d => d.InstanceId == id || d.CompanionInstanceIds?.Contains(id) == true);
        if (i < 0) return;
        var d = Devices[i];
        if (CompanionsOf(d).Count == 0)
        {
            Devices[i] = d with { IsDisabled = disabled };
            return;
        }
        var set = id == d.InstanceId ? PrimaryDisabled : CompanionDisabled;
        if (disabled) set.Add(id); else set.Remove(id);
        Devices[i] = d with { IsDisabled = PrimaryDisabled.Contains(d.InstanceId!) && CompanionsOf(d).All(CompanionDisabled.Contains) };
    }
}

internal sealed class BtSink : IBluetoothEventSink
{
    public readonly List<BluetoothDeviceEventItem> Events = new();
    public void Enqueue(BluetoothDeviceEventItem item) { lock (Events) Events.Add(item); }
    public List<BluetoothDeviceEventItem> Take()
    {
        lock (Events)
        {
            var c = Events.ToList();
            Events.Clear();
            return c;
        }
    }
}
