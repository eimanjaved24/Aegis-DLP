using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;

namespace EndpointDlp.Agent.Tests;

// Device trees shaped the way Windows reports them (instance ids, hardware
// and compatible ids, services, setup classes, parent links), and a fake
// device source that applies disable/enable to that tree.
internal static class UsbTestData
{
    public const string RootHub = @"USB\ROOT_HUB30\4&2a1b3c4d&0&0";

    public static UsbDeviceNode Node(string id, string? parent, string[]? hw = null, string[]? compat = null, string? service = null,
        string? setupClass = null, string? name = null) =>
        new(id, parent, hw ?? Array.Empty<string>(), compat ?? Array.Empty<string>(), service, setupClass, name, null, 0, false);

    public static List<UsbDeviceNode> Root() => new()
    {
        Node(RootHub, @"PCI\VEN_8086&DEV_A36D\3&11583659&0&A0", new[] { @"USB\ROOT_HUB30&VID8086&PIDA36D&REV0010", @"USB\ROOT_HUB30" },
            service: "USBHUB3", setupClass: "USB", name: "USB Root Hub (USB 3.0)"),
    };

    // A flash drive: USBSTOR (bulk-only) or UASPStor (USB Attached SCSI).
    public static List<UsbDeviceNode> FlashDrive(string serial = "4C530001230101117493", string vid = "0781", string pid = "5581",
        bool uas = false, string parent = RootHub, bool withSerial = true)
    {
        var suffix = withSerial ? serial : "5&3a8b1c2d&0&3";
        var id = $@"USB\VID_{vid.ToUpperInvariant()}&PID_{pid.ToUpperInvariant()}\{suffix}";
        var hw = new[] { $@"USB\VID_{vid.ToUpperInvariant()}&PID_{pid.ToUpperInvariant()}&REV_0100", $@"USB\VID_{vid.ToUpperInvariant()}&PID_{pid.ToUpperInvariant()}" };
        var compat = uas
            ? new[] { @"USB\Class_08&SubClass_06&Prot_62", @"USB\Class_08&SubClass_06", @"USB\Class_08" }
            : new[] { @"USB\Class_08&SubClass_06&Prot_50", @"USB\Class_08&SubClass_06", @"USB\Class_08" };
        var disk = uas
            ? Node(@"SCSI\Disk&Ven_Samsung&Prod_Portable_SSD_T5\5&1f2e3d4c&0&000000", id, service: "disk", setupClass: "DiskDrive", name: "Samsung Portable SSD T5")
            : Node($@"USBSTOR\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\{suffix}&0", id, service: "disk", setupClass: "DiskDrive", name: "SanDisk Ultra USB Device");
        return new() { Node(id, parent, hw, compat, uas ? "UASPStor" : "USBSTOR", "USB", "USB Mass Storage Device"), disk };
    }

    public static List<UsbDeviceNode> Keyboard(string vid = "046D", string pid = "C31C", string parent = RootHub)
    {
        var id = $@"USB\VID_{vid}&PID_{pid}\5&2b3c4d5e&0&4";
        return new()
        {
            Node(id, parent, new[] { $@"USB\VID_{vid}&PID_{pid}&REV_6400" }, new[] { @"USB\Class_03&SubClass_01&Prot_01", @"USB\Class_03&SubClass_01", @"USB\Class_03" },
                "HidUsb", "HIDClass", "USB Input Device"),
            Node($@"HID\VID_{vid}&PID_{pid}\7&1234abcd&0&0000", id, service: "kbdhid", setupClass: "Keyboard", name: "HID Keyboard Device"),
        };
    }

    public static List<UsbDeviceNode> Hub(string id = @"USB\VID_05E3&PID_0610\5&4c5d6e7f&0&1", string parent = RootHub) => new()
    {
        Node(id, parent, new[] { @"USB\VID_05E3&PID_0610&REV_9364" }, new[] { @"USB\Class_09&SubClass_00&Prot_02", @"USB\Class_09" }, "USBHUB3", "USB", "Generic USB Hub"),
    };

    // A modem / phone exposing CDC (control + data) and a storage interface.
    public static List<UsbDeviceNode> CompositeModem(string parent = RootHub)
    {
        const string id = @"USB\VID_12D1&PID_1506\ABCDEF012345";
        return new()
        {
            Node(id, parent, new[] { @"USB\VID_12D1&PID_1506&REV_0102" }, new[] { @"USB\DevClass_00&SubClass_00&Prot_00", @"USB\COMPOSITE" }, "usbccgp", "USB", "USB Composite Device"),
            Node(@"USB\VID_12D1&PID_1506&MI_00\6&1a2b3c4d&0&0000", id, new[] { @"USB\VID_12D1&PID_1506&REV_0102&MI_00" },
                new[] { @"USB\Class_02&SubClass_02&Prot_01", @"USB\Class_02" }, "usbser", "Ports", "Mobile Broadband Modem"),
            Node(@"USB\VID_12D1&PID_1506&MI_01\6&1a2b3c4d&0&0001", id, new[] { @"USB\VID_12D1&PID_1506&REV_0102&MI_01" },
                new[] { @"USB\Class_0A&SubClass_00&Prot_00", @"USB\Class_0A" }, "usbser", "Ports"),
            Node(@"USB\VID_12D1&PID_1506&MI_02\6&1a2b3c4d&0&0002", id, new[] { @"USB\VID_12D1&PID_1506&REV_0102&MI_02" },
                new[] { @"USB\Class_08&SubClass_06&Prot_50", @"USB\Class_08" }, "USBSTOR", "USB"),
            Node(@"USBSTOR\CdRom&Ven_HUAWEI&Prod_Mass_Storage\7&2b3c4d5e&0&ABCDEF012345&0", @"USB\VID_12D1&PID_1506&MI_02\6&1a2b3c4d&0&0002",
                service: "cdrom", setupClass: "CDROM"),
        };
    }

    // A keyboard that also exposes a storage interface (e.g. a driver disk).
    public static List<UsbDeviceNode> KeyboardWithStorage(string parent = RootHub)
    {
        const string id = @"USB\VID_1532&PID_0203\5&5d6e7f80&0&5";
        return new()
        {
            Node(id, parent, new[] { @"USB\VID_1532&PID_0203&REV_0200" }, new[] { @"USB\COMPOSITE" }, "usbccgp", "USB"),
            Node(@"USB\VID_1532&PID_0203&MI_00\6&2c3d4e5f&0&0000", id, new[] { @"USB\VID_1532&PID_0203&MI_00" },
                new[] { @"USB\Class_03&SubClass_01&Prot_01" }, "HidUsb", "HIDClass"),
            Node(@"HID\VID_1532&PID_0203&MI_00\7&3d4e5f60&0&0000", @"USB\VID_1532&PID_0203&MI_00\6&2c3d4e5f&0&0000", service: "kbdhid", setupClass: "Keyboard"),
            Node(@"USB\VID_1532&PID_0203&MI_01\6&2c3d4e5f&0&0001", id, new[] { @"USB\VID_1532&PID_0203&MI_01" },
                new[] { @"USB\Class_08&SubClass_06&Prot_50" }, "USBSTOR", "USB"),
        };
    }

    // A device whose descriptor request failed: no vendor/product, no class.
    public static List<UsbDeviceNode> DescriptorFailure(string parent = RootHub) => new()
    {
        Node(@"USB\VID_0000&PID_0002\5&6e7f8091&0&6", parent, new[] { @"USB\DEVICE_DESCRIPTOR_FAILURE" }, Array.Empty<string>(), null, "USB", "Unknown USB Device (Device Descriptor Request Failed)"),
    };

    public static UsbPolicySnapshot Policy(bool monitor = false, bool block = false, bool legacy = false, UsbConfig? config = null) =>
        UsbPolicySnapshot.FromPolicies(new List<PolicyItem>
        {
            new("11111111-1111-1111-1111-111111111111", UsbPolicyTypes.MonitorUsbDevices, monitor, "2026-10-11T00:00:00Z", UsbConfig: monitor ? config : null),
            new("22222222-2222-2222-2222-222222222222", UsbPolicyTypes.BlockUsbDevices, block, "2026-10-11T00:00:00Z", UsbConfig: block ? config : null),
            new("33333333-3333-3333-3333-333333333333", UsbPolicyTypes.LegacyBlockUsbStorage, legacy, "2026-10-11T00:00:00Z"),
        }, "usb-hash-1");

    public static UsbDevice Device(List<UsbDeviceNode> nodes, IReadOnlySet<string>? systemDisk = null) =>
        UsbDeviceClassifier.Build(new UsbTreeSnapshot(Root().Concat(nodes).ToList(), systemDisk ?? new HashSet<string>()))
            .Single(d => d.InstanceId == nodes[0].InstanceId);
}

internal sealed class FakeUsbDeviceSource : IUsbDeviceSource
{
    private readonly object _lock = new();
    public List<UsbDeviceNode> Nodes = UsbTestData.Root();
    public IReadOnlySet<string>? SystemDisk = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public readonly HashSet<string> FailDisable = new(StringComparer.OrdinalIgnoreCase);
    public readonly HashSet<string> IgnoreDisable = new(StringComparer.OrdinalIgnoreCase); // call "succeeds", status unchanged
    public readonly List<string> Disabled = new();
    public readonly List<string> Enabled = new();
    public Action? Notify;
    public bool SubscribeFails;

    public void Plug(List<UsbDeviceNode> nodes) { lock (_lock) Nodes.AddRange(nodes); }
    public void Unplug(string deviceInstanceId)
    {
        lock (_lock)
        {
            var gone = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { deviceInstanceId };
            bool changed;
            do
            {
                changed = false;
                foreach (var n in Nodes.Where(n => n.ParentInstanceId is not null && gone.Contains(n.ParentInstanceId) && !gone.Contains(n.InstanceId)).ToList())
                    changed |= gone.Add(n.InstanceId);
            } while (changed);
            Nodes.RemoveAll(n => gone.Contains(n.InstanceId));
        }
    }

    public UsbTreeSnapshot Snapshot()
    {
        lock (_lock) return new UsbTreeSnapshot(Nodes.ToList(), SystemDisk);
    }

    public IDisposable? Subscribe(Action changed, out string? error)
    {
        if (SubscribeFails) { error = "notifications unavailable"; return null; }
        error = null;
        Notify = changed;
        return new Unsubscriber(this);
    }

    private sealed class Unsubscriber(FakeUsbDeviceSource s) : IDisposable
    {
        public void Dispose() => s.Notify = null;
    }

    public UsbControlResult Disable(string instanceId)
    {
        lock (_lock)
        {
            Disabled.Add(instanceId);
            if (FailDisable.Contains(instanceId)) return new(false, 0x17, "Windows refused: the device is in use");
            if (IgnoreDisable.Contains(instanceId)) return new(true, 0, "disabled");
            Set(instanceId, true);
            return new(true, 0, "disabled");
        }
    }

    public UsbControlResult Enable(string instanceId)
    {
        lock (_lock)
        {
            Enabled.Add(instanceId);
            Set(instanceId, false);
            return new(true, 0, "enabled");
        }
    }

    public (bool Present, bool Disabled, int ProblemCode) Status(string instanceId)
    {
        lock (_lock)
        {
            var n = Nodes.FirstOrDefault(x => x.InstanceId.Equals(instanceId, StringComparison.OrdinalIgnoreCase));
            return n is null ? (false, false, 0) : (true, n.IsDisabled, n.ProblemCode);
        }
    }

    private void Set(string id, bool disabled)
    {
        var i = Nodes.FindIndex(x => x.InstanceId.Equals(id, StringComparison.OrdinalIgnoreCase));
        if (i >= 0) Nodes[i] = Nodes[i] with { IsDisabled = disabled, ProblemCode = disabled ? 22 : 0 };
    }
}

internal sealed class UsbListSink : IUsbEventSink
{
    public readonly List<UsbDeviceEventItem> Events = new();
    public void Enqueue(UsbDeviceEventItem item) { lock (Events) Events.Add(item); }
    public List<UsbDeviceEventItem> Take()
    {
        lock (Events)
        {
            var copy = Events.ToList();
            Events.Clear();
            return copy;
        }
    }
}
