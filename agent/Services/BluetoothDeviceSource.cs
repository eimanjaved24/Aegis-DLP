using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;

namespace EndpointDlp.Agent.Services;

public sealed record BluetoothControlResult(bool Success, string Detail);

// The Windows side of Bluetooth device security, behind an interface so
// discovery, classification, policy and remediation are tested without
// pairing devices (FakeBluetoothDeviceSource in the tests).
public interface IBluetoothDeviceSource
{
    BluetoothSnapshot Snapshot();

    // Device-interface arrival/removal notifications for Classic and LE
    // devices; the callback only signals a rescan. Null if unavailable.
    IDisposable? Subscribe(Action changed, out string? error);

    BluetoothControlResult DisableNode(string instanceId);
    BluetoothControlResult EnableNode(string instanceId);
    (bool Present, bool Disabled) NodeStatus(string instanceId);

    // BluetoothRemoveDevice: removes the pairing (bond) -- Classic and LE.
    BluetoothControlResult RemovePairing(string address);
}

// Reads two sources and merges them by address, never scanning the air:
//   * the device tree (SetupAPI / CfgMgr32): BTHENUM\DEV_<addr> (Classic) and
//     BTHLE\DEV_<addr> (Low Energy) device nodes exist for paired devices;
//     their service nodes (BTHENUM\{uuid}…_<addr>, BTHLEDEVICE\{uuid}…_<addr>)
//     give service / GATT UUIDs and, when the device has the Device ID
//     profile, a vendor/product id ("VID&0001004C_PID&…" -- 0001 = Bluetooth
//     SIG, 0002 = USB-IF). LOCALMFG in those ids is the PC's radio, not the
//     device, and is ignored. The radio itself (USB\… / BTH\MS_…) is never a
//     device here.
//   * the Bluetooth API's cache (BluetoothFindFirstDevice with
//     fIssueInquiry = FALSE): Class of Device, connected and authenticated
//     (paired) flags for Classic devices.
// Low Energy connection state is not reliably exposed to Win32 and is
// reported as unknown. No pairing keys, link keys or PINs are read.
[SupportedOSPlatform("windows")]
public sealed partial class WindowsBluetoothDeviceSource : IBluetoothDeviceSource
{
    [GeneratedRegex(@"^(?<kind>BTHENUM|BTHLE)\\DEV_(?<addr>[0-9A-F]{12})\\", RegexOptions.IgnoreCase)]
    private static partial Regex DeviceNodeRegex();

    [GeneratedRegex(@"^(?:BTHENUM|BTHLEDEVICE)\\\{(?<uuid>[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})\}", RegexOptions.IgnoreCase)]
    private static partial Regex ServiceNodeRegex();

    [GeneratedRegex(@"VID&(?<src>0001|0002|01|02)(?<vid>[0-9A-F]{4})_PID&(?<pid>[0-9A-F]{4})", RegexOptions.IgnoreCase)]
    private static partial Regex VendorRegex();

    public BluetoothSnapshot Snapshot()
    {
        var devices = new Dictionary<string, Builder>(StringComparer.OrdinalIgnoreCase);
        string? error = null;
        try
        {
            foreach (var n in EnumerateNodes())
            {
                var dm = DeviceNodeRegex().Match(n.Id);
                if (dm.Success)
                {
                    var b = Get(devices, dm.Groups["addr"].Value.ToUpperInvariant());
                    var le = dm.Groups["kind"].Value.Equals("BTHLE", StringComparison.OrdinalIgnoreCase);
                    b.Nodes.Add((n.Id, le, n.Disabled));
                    b.Name ??= n.Name;
                    b.Paired ??= true; // Windows creates these nodes for paired devices
                    b.Sources.Add("device_tree");
                    continue;
                }
                var sm = ServiceNodeRegex().Match(n.Id);
                if (!sm.Success) continue;
                // The device's address is the last 12-hex run in the service node id.
                var addr = Regex.Matches(n.Id, @"(?<![0-9A-F])[0-9A-F]{12}(?![0-9A-F])", RegexOptions.IgnoreCase).LastOrDefault()?.Value.ToUpperInvariant();
                if (addr is null) continue;
                var sb = Get(devices, addr);
                sb.Services.Add(sm.Groups["uuid"].Value.ToLowerInvariant());
                // Service nodes are siblings of the device node, not children:
                // disabling the device node leaves e.g. its HID service running.
                // Only nodes with a running driver (or disabled already, by us)
                // matter; a driverless one does nothing and cannot be verified.
                if (n.Started || n.Disabled) sb.ServiceNodes.Add((n.Id, n.Disabled));
                foreach (var hw in n.HardwareIds.Prepend(n.Id))
                {
                    var vm = VendorRegex().Match(hw);
                    if (!vm.Success || sb.VendorId is not null) continue;
                    sb.VendorId = vm.Groups["vid"].Value.ToLowerInvariant();
                    sb.ProductId = vm.Groups["pid"].Value.ToLowerInvariant();
                    sb.VendorSource = vm.Groups["src"].Value.TrimStart('0') == "2" ? "usb_if" : "bluetooth_sig";
                }
            }
        }
        catch (Exception ex)
        {
            error = "device tree: " + ex.Message;
        }

        var radio = false;
        try
        {
            radio = RadioPresent();
            if (radio)
            {
                foreach (var info in CachedDevices())
                {
                    var addr = info.Address.ToString("X12");
                    var b = Get(devices, addr);
                    b.Transport ??= BluetoothTransports.Classic;
                    b.Cod = info.ulClassofDevice;
                    b.Connected = info.fConnected;
                    b.Paired = info.fAuthenticated || b.InstanceId is not null;
                    b.Name ??= info.szName;
                    b.Sources.Add("bluetooth_api");
                }
            }
        }
        catch (Exception ex)
        {
            error = (error is null ? "" : error + "; ") + "bluetooth api: " + ex.Message;
        }

        var records = devices
            .Where(kv => kv.Value.InstanceId is not null || kv.Value.Sources.Contains("bluetooth_api")) // service-only fragments are not devices
            .Select(kv => kv.Value.ToRecord(kv.Key))
            .ToList();
        return new BluetoothSnapshot(records, radio, error);
    }

    private static Builder Get(Dictionary<string, Builder> d, string addr)
    {
        if (!d.TryGetValue(addr, out var b)) d[addr] = b = new Builder();
        return b;
    }

    private sealed class Builder
    {
        public string? Transport, Name, VendorId, VendorSource, ProductId;
        public uint? Cod;
        public bool? Paired, Connected;
        // Device nodes for this address: a dual-mode device has a Classic and an LE one.
        public readonly List<(string Id, bool Le, bool Disabled)> Nodes = new();
        public readonly List<(string Id, bool Disabled)> ServiceNodes = new();
        // The Classic node when there is one (fixed order, so the device does
        // not flip between transports from scan to scan), else the LE one.
        private (string Id, bool Le, bool Disabled)? Primary => Nodes.Count == 0 ? null : Nodes.OrderBy(x => x.Le).ThenBy(x => x.Id, StringComparer.Ordinal).First();
        public string? InstanceId => Primary?.Id;
        public readonly HashSet<string> Services = new(StringComparer.OrdinalIgnoreCase);
        public readonly HashSet<string> Sources = new();

        public BluetoothDeviceRecord ToRecord(string addr) => ToRecordCore(addr,
            Primary is { } p ? (p.Le ? BluetoothTransports.LowEnergy : BluetoothTransports.Classic) : Transport);

        private BluetoothDeviceRecord ToRecordCore(string addr, string? Transport) => new(
            InstanceId, BluetoothIdentifiers.NormalizeAddress(addr), Transport ?? BluetoothTransports.Unknown,
            BluetoothIdentifiers.Sanitize(Name, 128), Cod, Services.OrderBy(s => s).Take(64).ToList(), VendorId, VendorSource, ProductId,
            Paired, Transport == BluetoothTransports.LowEnergy ? null : Connected,
            Nodes.Count > 0 && Nodes.All(x => x.Disabled) && ServiceNodes.All(x => x.Disabled), Sources.OrderBy(s => s).ToList(),
            Sources.Contains("bluetooth_api") || Transport == BluetoothTransports.LowEnergy ? Array.Empty<string>() : new[] { "not in the Bluetooth API's device list" },
            Companions());

        // The other device node of a dual-mode device, then the running service nodes.
        private List<string>? Companions()
        {
            if (InstanceId is null) return null;
            var ids = Nodes.Select(x => x.Id).Where(id => id != InstanceId).OrderBy(id => id, StringComparer.Ordinal)
                .Concat(ServiceNodes.Select(x => x.Id).OrderBy(id => id, StringComparer.Ordinal)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            return ids.Count > 0 ? ids : null;
        }
    }

    // --- device tree --------------------------------------------------------------------------

    private sealed record Node(string Id, string? Name, IReadOnlyList<string> HardwareIds, bool Disabled, bool Started);

    private static IEnumerable<Node> EnumerateNodes()
    {
        var set = SetupDiGetClassDevs(IntPtr.Zero, null, IntPtr.Zero, DigcfPresent | DigcfAllClasses);
        if (set == InvalidHandle) throw new InvalidOperationException($"SetupDiGetClassDevs failed (Win32 {Marshal.GetLastWin32Error()})");
        var result = new List<Node>();
        try
        {
            var info = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
            var buf = new char[512];
            for (uint i = 0; SetupDiEnumDeviceInfo(set, i, ref info) && result.Count < 2048; i++)
            {
                if (CM_Get_Device_ID(info.DevInst, buf, buf.Length, 0) != 0) continue;
                var id = Z(buf);
                if (!id.StartsWith("BTH", StringComparison.OrdinalIgnoreCase)) continue;
                CM_Get_DevNode_Status(out var status, out var problem, info.DevInst, 0);
                result.Add(new Node(id, Str(set, ref info, SpdrpFriendlyName) ?? Str(set, ref info, SpdrpDeviceDesc),
                    MultiSz(set, ref info, SpdrpHardwareId), (status & DnHasProblem) != 0 && problem == CmProbDisabled, (status & DnStarted) != 0));
            }
        }
        finally { SetupDiDestroyDeviceInfoList(set); }
        return result;
    }

    public IDisposable? Subscribe(Action changed, out string? error)
    {
        error = null;
        var sub = new Subscription(changed);
        foreach (var guid in new[] { GuidBthportDeviceInterface, GuidBluetoothLeDeviceInterface })
        {
            var filter = new CM_NOTIFY_FILTER { cbSize = (uint)Marshal.SizeOf<CM_NOTIFY_FILTER>(), FilterType = 0, ClassGuid = guid };
            var cr = CM_Register_Notification(ref filter, IntPtr.Zero, sub.Callback, out var h);
            if (cr != 0)
            {
                error = $"CM_Register_Notification failed (CONFIGRET {cr})";
                sub.Dispose();
                return null;
            }
            sub.Handles.Add(h);
        }
        return sub;
    }

    public BluetoothControlResult DisableNode(string instanceId) => Control(instanceId, enable: false);
    public BluetoothControlResult EnableNode(string instanceId) => Control(instanceId, enable: true);

    public (bool Present, bool Disabled) NodeStatus(string instanceId)
    {
        if (CM_Locate_DevNode(out var dev, instanceId, 0) != 0) return (false, false);
        if (CM_Get_DevNode_Status(out var status, out var problem, dev, 0) != 0) return (true, false);
        return (true, (status & DnHasProblem) != 0 && problem == CmProbDisabled);
    }

    private static BluetoothControlResult Control(string instanceId, bool enable)
    {
        var cr = CM_Locate_DevNode(out var dev, instanceId, 0);
        if (cr != 0) return new(false, $"device node not found (CONFIGRET {cr})");
        cr = enable ? CM_Enable_DevNode(dev, 0) : CM_Disable_DevNode(dev, CmDisableUiNotOk);
        return cr switch
        {
            0 => new(true, enable ? "enabled" : "disabled"),
            0x33 => new(false, "access denied: the agent service must run as LocalSystem / administrator"),
            0x17 => new(false, "Windows refused: the device is in use"),
            0x31 => new(false, "Windows reports the device cannot be disabled"),
            0x28 => new(false, BluetoothControlDetails.NotDisableable),
            _ => new(false, $"CONFIGRET {cr}"),
        };
    }

    // --- Bluetooth API --------------------------------------------------------------------------

    public BluetoothControlResult RemovePairing(string address)
    {
        if (BluetoothIdentifiers.NormalizeAddress(address) is not { } a) return new(false, "no valid address");
        var addr = Convert.ToUInt64(a, 16);
        var rc = BluetoothRemoveDevice(ref addr);
        return rc switch
        {
            0 => new(true, "pairing removed"),
            1168 => new(false, "Windows reports the device is not paired (ERROR_NOT_FOUND)"),
            5 => new(false, "access denied: the agent service must run as LocalSystem / administrator"),
            _ => new(false, $"BluetoothRemoveDevice failed (Win32 {rc})"),
        };
    }

    private static bool RadioPresent()
    {
        var p = new BLUETOOTH_FIND_RADIO_PARAMS { dwSize = (uint)Marshal.SizeOf<BLUETOOTH_FIND_RADIO_PARAMS>() };
        var find = BluetoothFindFirstRadio(ref p, out var radio);
        if (find == IntPtr.Zero) return false;
        CloseHandle(radio);
        BluetoothFindRadioClose(find);
        return true;
    }

    private static List<BLUETOOTH_DEVICE_INFO> CachedDevices()
    {
        var list = new List<BLUETOOTH_DEVICE_INFO>();
        var search = new BLUETOOTH_DEVICE_SEARCH_PARAMS
        {
            dwSize = (uint)Marshal.SizeOf<BLUETOOTH_DEVICE_SEARCH_PARAMS>(),
            fReturnAuthenticated = true, fReturnRemembered = true, fReturnConnected = true,
            fReturnUnknown = false, fIssueInquiry = false, cTimeoutMultiplier = 0, hRadio = IntPtr.Zero,
        };
        var info = new BLUETOOTH_DEVICE_INFO { dwSize = (uint)Marshal.SizeOf<BLUETOOTH_DEVICE_INFO>() };
        var find = BluetoothFindFirstDevice(ref search, ref info);
        if (find == IntPtr.Zero) return list; // none, or no radio
        try
        {
            do
            {
                list.Add(info);
                info = new BLUETOOTH_DEVICE_INFO { dwSize = (uint)Marshal.SizeOf<BLUETOOTH_DEVICE_INFO>() };
            } while (list.Count < 256 && BluetoothFindNextDevice(find, ref info));
        }
        finally { BluetoothFindDeviceClose(find); }
        return list;
    }

    // --- interop -------------------------------------------------------------------------------

    private static string Z(char[] b)
    {
        var n = Array.IndexOf(b, '\0');
        return new string(b, 0, n < 0 ? b.Length : n);
    }

    private static byte[]? Property(IntPtr set, ref SP_DEVINFO_DATA info, uint property)
    {
        var buf = new byte[2048];
        return SetupDiGetDeviceRegistryProperty(set, ref info, property, out _, buf, (uint)buf.Length, out var size) && size <= buf.Length
            ? buf.AsSpan(0, (int)size).ToArray() : null;
    }

    private static string? Str(IntPtr set, ref SP_DEVINFO_DATA info, uint property)
    {
        var b = Property(set, ref info, property);
        return b is null ? null : System.Text.Encoding.Unicode.GetString(b).TrimEnd('\0');
    }

    private static IReadOnlyList<string> MultiSz(IntPtr set, ref SP_DEVINFO_DATA info, uint property)
    {
        var b = Property(set, ref info, property);
        return b is null ? Array.Empty<string>() : System.Text.Encoding.Unicode.GetString(b).Split('\0', StringSplitOptions.RemoveEmptyEntries).Take(16).ToList();
    }

    private sealed class Subscription : IDisposable
    {
        private readonly Action _changed;
        public readonly List<IntPtr> Handles = new();
        public readonly CmNotifyCallback Callback;

        public Subscription(Action changed)
        {
            _changed = changed;
            Callback = (_, _, _, _, _) =>
            {
                try { _changed(); } catch { /* never let an exception reach the native callback */ }
                return 0;
            };
        }

        public void Dispose()
        {
            foreach (var h in Handles) CM_Unregister_Notification(h);
            Handles.Clear();
        }
    }

    private const uint DigcfPresent = 0x2, DigcfAllClasses = 0x4;
    private const uint SpdrpDeviceDesc = 0x0, SpdrpHardwareId = 0x1, SpdrpFriendlyName = 0xC;
    private const uint DnHasProblem = 0x400, DnStarted = 0x8, CmProbDisabled = 22, CmDisableUiNotOk = 0x4;
    private static readonly IntPtr InvalidHandle = new(-1);
    private static readonly Guid GuidBthportDeviceInterface = new("0850302A-B344-4FDA-9BE9-90576B8D46F0");
    private static readonly Guid GuidBluetoothLeDeviceInterface = new("781AEE18-7733-4CE4-ADD0-91F41C67B592");

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVINFO_DATA { public uint cbSize; public Guid ClassGuid; public uint DevInst; public IntPtr Reserved; }

    [StructLayout(LayoutKind.Sequential, Size = 416)]
    private struct CM_NOTIFY_FILTER { public uint cbSize; public uint Flags; public uint FilterType; public uint Reserved; public Guid ClassGuid; }

    [StructLayout(LayoutKind.Sequential)]
    private struct BLUETOOTH_FIND_RADIO_PARAMS { public uint dwSize; }

    [StructLayout(LayoutKind.Sequential)]
    private struct BLUETOOTH_DEVICE_SEARCH_PARAMS
    {
        public uint dwSize;
        [MarshalAs(UnmanagedType.Bool)] public bool fReturnAuthenticated;
        [MarshalAs(UnmanagedType.Bool)] public bool fReturnRemembered;
        [MarshalAs(UnmanagedType.Bool)] public bool fReturnUnknown;
        [MarshalAs(UnmanagedType.Bool)] public bool fReturnConnected;
        [MarshalAs(UnmanagedType.Bool)] public bool fIssueInquiry;
        public byte cTimeoutMultiplier;
        public IntPtr hRadio;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEMTIME { public ushort Year, Month, DayOfWeek, Day, Hour, Minute, Second, Milliseconds; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct BLUETOOTH_DEVICE_INFO
    {
        public uint dwSize;
        public ulong Address;
        public uint ulClassofDevice;
        [MarshalAs(UnmanagedType.Bool)] public bool fConnected;
        [MarshalAs(UnmanagedType.Bool)] public bool fRemembered;
        [MarshalAs(UnmanagedType.Bool)] public bool fAuthenticated;
        public SYSTEMTIME stLastSeen;
        public SYSTEMTIME stLastUsed;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 248)] public string szName;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint CmNotifyCallback(IntPtr hNotify, IntPtr context, uint action, IntPtr eventData, uint eventDataSize);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr SetupDiGetClassDevs(IntPtr classGuid, string? enumerator, IntPtr hwnd, uint flags);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInfo(IntPtr set, uint index, ref SP_DEVINFO_DATA info);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool SetupDiGetDeviceRegistryProperty(IntPtr set, ref SP_DEVINFO_DATA info, uint property, out uint type, byte[] buffer, uint size, out uint required);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_ID(uint devInst, char[] buffer, int length, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Get_DevNode_Status(out uint status, out uint problem, uint devInst, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Locate_DevNode(out uint devInst, string instanceId, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Disable_DevNode(uint devInst, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Enable_DevNode(uint devInst, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Register_Notification(ref CM_NOTIFY_FILTER filter, IntPtr context, CmNotifyCallback callback, out IntPtr handle);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Unregister_Notification(IntPtr handle);

    [DllImport("BluetoothAPIs.dll", SetLastError = true)]
    private static extern IntPtr BluetoothFindFirstRadio(ref BLUETOOTH_FIND_RADIO_PARAMS p, out IntPtr radio);
    [DllImport("BluetoothAPIs.dll", SetLastError = true)]
    private static extern bool BluetoothFindRadioClose(IntPtr find);
    [DllImport("BluetoothAPIs.dll", SetLastError = true)]
    private static extern IntPtr BluetoothFindFirstDevice(ref BLUETOOTH_DEVICE_SEARCH_PARAMS search, ref BLUETOOTH_DEVICE_INFO info);
    [DllImport("BluetoothAPIs.dll", SetLastError = true)]
    private static extern bool BluetoothFindNextDevice(IntPtr find, ref BLUETOOTH_DEVICE_INFO info);
    [DllImport("BluetoothAPIs.dll", SetLastError = true)]
    private static extern bool BluetoothFindDeviceClose(IntPtr find);
    [DllImport("BluetoothAPIs.dll", SetLastError = true)]
    private static extern uint BluetoothRemoveDevice(ref ulong address);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);
}
