using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace EndpointDlp.Agent.Services;

public sealed record UsbControlResult(bool Success, uint ConfigRet, string Detail);

// The Windows side of USB device security, behind an interface so discovery,
// classification, policy and enforcement are tested without plugging
// devices in (see FakeUsbDeviceSource in the tests).
public interface IUsbDeviceSource
{
    // Every present device node under a USB controller (and their storage /
    // HID descendants), plus the system disk's device ids.
    UsbTreeSnapshot Snapshot();

    // Device-arrival/removal notifications; the callback only signals a
    // rescan (the snapshot diff is the source of truth). Returns null when
    // notifications are unavailable (the periodic rescan still runs).
    IDisposable? Subscribe(Action changed, out string? error);

    UsbControlResult Disable(string instanceId);
    UsbControlResult Enable(string instanceId);

    // (present, disabled, problem code) for one node.
    (bool Present, bool Disabled, int ProblemCode) Status(string instanceId);
}

// SetupAPI / CfgMgr32 implementation. Reads Windows' device records only:
// hardware ids, compatible ids, service, setup class, names and status. It
// never opens a device for I/O, never sends USB requests and never reads a
// volume; descriptor-only fields (string descriptors, bcdUSB, power draw)
// are therefore not collected ("descriptor_access": "not_attempted").
// Disable/Enable use CM_Disable_DevNode / CM_Enable_DevNode -- what Device
// Manager's "Disable device" does -- and need administrator / LocalSystem.
[SupportedOSPlatform("windows")]
public sealed class WindowsUsbDeviceSource : IUsbDeviceSource
{
    private const int MaxNodes = 4096;

    public UsbTreeSnapshot Snapshot()
    {
        var all = new List<(string Id, uint DevInst)>();
        var set = SetupDiGetClassDevs(IntPtr.Zero, null, IntPtr.Zero, DigcfPresent | DigcfAllClasses);
        if (set == InvalidHandle) return new UsbTreeSnapshot(Array.Empty<UsbDeviceNode>(), null, $"SetupDiGetClassDevs failed (Win32 {Marshal.GetLastWin32Error()})");
        try
        {
            var info = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
            var idBuf = new char[512];
            for (uint i = 0; SetupDiEnumDeviceInfo(set, i, ref info) && all.Count < MaxNodes * 4; i++)
            {
                if (CM_Get_Device_ID(info.DevInst, idBuf, idBuf.Length, 0) == CrSuccess)
                    all.Add((Z(idBuf), info.DevInst));
            }

            var parents = all.ToDictionary(a => a.Id, a => ParentId(a.DevInst), StringComparer.OrdinalIgnoreCase);
            bool UnderUsb(string id)
            {
                for (var cur = id; cur is not null; cur = parents.TryGetValue(cur, out var p) ? p : null)
                    if (cur.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase)) return true;
                return false;
            }

            var nodes = new List<UsbDeviceNode>();
            info = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
            for (uint i = 0; SetupDiEnumDeviceInfo(set, i, ref info) && nodes.Count < MaxNodes; i++)
            {
                if (CM_Get_Device_ID(info.DevInst, idBuf, idBuf.Length, 0) != CrSuccess) continue;
                var id = Z(idBuf);
                if (!UnderUsb(id)) continue;
                CM_Get_DevNode_Status(out var status, out var problem, info.DevInst, 0);
                nodes.Add(new UsbDeviceNode(
                    id,
                    parents.TryGetValue(id, out var parent) ? parent : null,
                    MultiSz(set, ref info, SpdrpHardwareId),
                    MultiSz(set, ref info, SpdrpCompatibleIds),
                    Str(set, ref info, SpdrpService),
                    Str(set, ref info, SpdrpClass),
                    Str(set, ref info, SpdrpFriendlyName) ?? Str(set, ref info, SpdrpDeviceDesc),
                    Str(set, ref info, SpdrpMfg),
                    (int)problem,
                    (status & DnHasProblem) != 0 && problem == CmProbDisabled));
            }
            return new UsbTreeSnapshot(nodes, SystemDiskIds(out var err), err);
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(set);
        }
    }

    public IDisposable? Subscribe(Action changed, out string? error)
    {
        error = null;
        var subscription = new Subscription(changed);
        foreach (var guid in new[] { GuidDevInterfaceUsbDevice, GuidDevInterfaceDisk })
        {
            var filter = new CM_NOTIFY_FILTER { cbSize = (uint)Marshal.SizeOf<CM_NOTIFY_FILTER>(), FilterType = CmNotifyFilterTypeDeviceInterface, ClassGuid = guid };
            var cr = CM_Register_Notification(ref filter, IntPtr.Zero, subscription.Callback, out var handle);
            if (cr != CrSuccess)
            {
                error = $"CM_Register_Notification failed (CONFIGRET {cr})";
                subscription.Dispose();
                return null;
            }
            subscription.Handles.Add(handle);
        }
        // A drive blocked by block_usb_storage never starts, so it never
        // enables a device interface and the filters above stay silent: the
        // connection would only be seen if a periodic rescan fell while it was
        // plugged in. Every device-node arrival and removal also signals a
        // rescan. Best effort: the interface filters still work without it.
        var all = new CM_NOTIFY_FILTER
        {
            cbSize = (uint)Marshal.SizeOf<CM_NOTIFY_FILTER>(),
            Flags = CmNotifyFilterFlagAllDeviceInstances,
            FilterType = CmNotifyFilterTypeDeviceInstance,
        };
        if (CM_Register_Notification(ref all, IntPtr.Zero, subscription.Callback, out var allHandle) == CrSuccess)
            subscription.Handles.Add(allHandle);
        return subscription;
    }

    public UsbControlResult Disable(string instanceId) => Control(instanceId, enable: false);
    public UsbControlResult Enable(string instanceId) => Control(instanceId, enable: true);

    public (bool Present, bool Disabled, int ProblemCode) Status(string instanceId)
    {
        if (CM_Locate_DevNode(out var devInst, instanceId, CmLocateDevnodeNormal) != CrSuccess) return (false, false, 0);
        if (CM_Get_DevNode_Status(out var status, out var problem, devInst, 0) != CrSuccess) return (true, false, 0);
        return (true, (status & DnHasProblem) != 0 && problem == CmProbDisabled, (int)problem);
    }

    private static readonly TimeSpan VetoRetryWindow = TimeSpan.FromSeconds(8);

    private static UsbControlResult Control(string instanceId, bool enable)
    {
        var cr = CM_Locate_DevNode(out var devInst, instanceId, CmLocateDevnodeNormal);
        if (cr != CrSuccess) return new(false, cr, $"device not found (CONFIGRET {cr})");
        cr = enable ? CM_Enable_DevNode(devInst, 0) : CM_Disable_DevNode(devInst, CmDisableUiNotOk);
        var dismounted = "";
        if (!enable && (cr == CrRemoveVetoed || cr == CrInvalidDevnode))
        {
            // The decision is made as the USB device arrives; Windows then
            // mounts its volume, and Explorer, the indexer or the antivirus
            // open it, so the disable is vetoed. For up to VetoRetryWindow,
            // once a second: flush and dismount the device's own volumes (they
            // may only now have appeared) and try again at once, before
            // anything opens them again.
            var letters = new List<string>();
            var deadline = DateTime.UtcNow + VetoRetryWindow;
            while ((cr == CrRemoveVetoed || cr == CrInvalidDevnode) && DateTime.UtcNow < deadline)
            {
                if (cr == CrInvalidDevnode)
                {
                    // The node was rebuilt while the drive set up: find it again.
                    Thread.Sleep(500);
                    if (CM_Locate_DevNode(out devInst, instanceId, CmLocateDevnodeNormal) != CrSuccess) continue;
                }
                var now = DismountVolumesOf(devInst);
                letters.AddRange(now.Except(letters, StringComparer.OrdinalIgnoreCase));
                cr = CM_Disable_DevNode(devInst, CmDisableUiNotOk);
                if (cr == CrRemoveVetoed) Thread.Sleep(1000);
            }
            if (cr == CrRemoveVetoed)
            {
                // Last resort: Windows' "safely remove" of the device. It is
                // vetoed by the same open handles, but it says who holds them,
                // and if it succeeds the drive is gone until it is replugged.
                var vetoName = new char[400];
                var removed = CM_Query_And_Remove_SubTree(devInst, out var vetoType, vetoName, vetoName.Length, CmRemoveUiNotOk | CmRemoveNoRestart);
                if (removed == CrSuccess)
                    return new(true, removed, "removed from Windows (safe removal) after the disable was refused; it stays off until it is replugged"
                        + (letters.Count > 0 ? $"; dismounted {string.Join(", ", letters)}" : ""));
                var who = Z(vetoName);
                dismounted += $"; safe removal vetoed too: {VetoTypeName(vetoType)}{(who.Length > 0 ? " by " + who : "")}";
            }
            dismounted = (cr == CrInvalidDevnode ? " (the device node kept changing)"
                : letters.Count > 0
                ? $" (after dismounting {string.Join(", ", letters)})"
                : " (no volume of the device found to dismount)") + dismounted;
        }
        return cr switch
        {
            CrSuccess => new(true, cr, enable ? "enabled" : "disabled" + dismounted),
            CrAccessDenied => new(false, cr, "access denied: the agent service must run as LocalSystem / administrator"),
            CrRemoveVetoed => new(false, cr, "Windows refused: the device is in use (open files or a running transfer)" + dismounted),
            CrNotDisableable => new(false, cr, "Windows reports the device cannot be disabled"),
            _ => new(false, cr, $"CONFIGRET {cr}"),
        };
    }

    private static string VetoTypeName(uint t) => t switch
    {
        1 => "legacy device", 2 => "pending close", 3 => "application", 4 => "service", 5 => "open handle",
        6 => "device", 7 => "driver", 8 => "illegal request", 9 => "insufficient power", 10 => "not disableable",
        11 => "legacy driver", 12 => "insufficient rights", 13 => "already removed", _ => $"veto type {t}",
    };

    private static string? ParentId(uint devInst)
    {
        if (CM_Get_Parent(out var parent, devInst, 0) != CrSuccess) return null;
        var buf = new char[512];
        return CM_Get_Device_ID(parent, buf, buf.Length, 0) == CrSuccess ? Z(buf) : null;
    }

    private static string Z(char[] b)
    {
        var n = Array.IndexOf(b, '\0');
        return new string(b, 0, n < 0 ? b.Length : n);
    }

    private static byte[]? Property(IntPtr set, ref SP_DEVINFO_DATA info, uint property)
    {
        var buf = new byte[2048];
        return SetupDiGetDeviceRegistryProperty(set, ref info, property, out _, buf, (uint)buf.Length, out var size) && size <= buf.Length
            ? buf.AsSpan(0, (int)size).ToArray()
            : null;
    }

    private static string? Str(IntPtr set, ref SP_DEVINFO_DATA info, uint property)
    {
        var b = Property(set, ref info, property);
        return b is null ? null : System.Text.Encoding.Unicode.GetString(b).TrimEnd('\0');
    }

    private static IReadOnlyList<string> MultiSz(IntPtr set, ref SP_DEVINFO_DATA info, uint property)
    {
        var b = Property(set, ref info, property);
        return b is null
            ? Array.Empty<string>()
            : System.Text.Encoding.Unicode.GetString(b).Split('\0', StringSplitOptions.RemoveEmptyEntries).Take(32).ToList();
    }

    // The device ids of the disk(s) holding the Windows volume: the disk
    // number of %SystemDrive% matched against every disk interface's disk
    // number. Handles are opened with no access rights (metadata IOCTL only).
    private static IReadOnlySet<string>? SystemDiskIds(out string? error)
    {
        error = null;
        try
        {
            var systemRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))!.TrimEnd('\\');
            var systemDisk = DiskNumber(@"\\.\" + systemRoot);
            if (systemDisk is null) { error = "system disk number unavailable"; return null; }
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var guid = GuidDevInterfaceDisk;
            var set = SetupDiGetClassDevs(ref guid, null, IntPtr.Zero, DigcfPresent | DigcfDeviceInterface);
            if (set == InvalidHandle) { error = "disk interfaces unavailable"; return null; }
            try
            {
                var iface = new SP_DEVICE_INTERFACE_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVICE_INTERFACE_DATA>() };
                for (uint i = 0; SetupDiEnumDeviceInterfaces(set, IntPtr.Zero, ref guid, i, ref iface); i++)
                {
                    var info = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
                    var detail = Marshal.AllocHGlobal(2048);
                    try
                    {
                        Marshal.WriteInt32(detail, IntPtr.Size == 8 ? 8 : 6);
                        if (!SetupDiGetDeviceInterfaceDetail(set, ref iface, detail, 2048, out _, ref info)) continue;
                        var path = Marshal.PtrToStringUni(detail + 4);
                        if (path is null || DiskNumber(path) != systemDisk) continue;
                        var buf = new char[512];
                        if (CM_Get_Device_ID(info.DevInst, buf, buf.Length, 0) == CrSuccess)
                            ids.Add(Z(buf));
                    }
                    finally { Marshal.FreeHGlobal(detail); }
                }
            }
            finally { SetupDiDestroyDeviceInfoList(set); }
            return ids;
        }
        catch (Exception ex)
        {
            error = "system disk check failed: " + ex.Message;
            return null;
        }
    }

    // Flushes and force-dismounts every lettered volume that lies on a disk
    // below devInst, never one on the system disk, and returns their letters.
    // No handle is kept: an open volume handle, even the agent's own on a
    // dismounted volume, makes Windows veto the disable. Writes another
    // program had not yet flushed to the drive are lost; that is the point of
    // blocking it.
    private static List<string> DismountVolumesOf(uint devInst)
    {
        var letters = new List<string>();
        try
        {
            var disks = DiskNumbersBelow(devInst);
            if (disks.Count == 0) return letters;
            var systemRoot = Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows))!.TrimEnd('\\');
            var systemDisk = DiskNumber(@"\\.\" + systemRoot);
            foreach (var drive in DriveInfo.GetDrives())
            {
                var letter = drive.Name.TrimEnd('\\');
                if (letter.Equals(systemRoot, StringComparison.OrdinalIgnoreCase)) continue;
                var onDisks = VolumeDiskNumbers(@"\\.\" + letter);
                if (onDisks.Count == 0 || !onDisks.Any(disks.Contains)) continue;
                if (systemDisk is { } sd && onDisks.Contains(sd)) continue;
                using var h = CreateFile(@"\\.\" + letter, GenericRead | GenericWrite, FileShareReadWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
                if (h.IsInvalid) continue;
                FlushFileBuffers(h);
                DeviceIoControl(h, FsctlLockVolume, IntPtr.Zero, 0, null, 0, out _, IntPtr.Zero); // best effort; dismount works without it
                if (DeviceIoControl(h, FsctlDismountVolume, IntPtr.Zero, 0, null, 0, out _, IntPtr.Zero)) letters.Add(letter);
            }
        }
        catch
        {
            // Best effort: the disable is retried either way.
        }
        return letters;
    }

    // Disk numbers of the disk interfaces whose device node is devInst or
    // lies below it.
    private static HashSet<uint> DiskNumbersBelow(uint devInst)
    {
        var numbers = new HashSet<uint>();
        var guid = GuidDevInterfaceDisk;
        var set = SetupDiGetClassDevs(ref guid, null, IntPtr.Zero, DigcfPresent | DigcfDeviceInterface);
        if (set == InvalidHandle) return numbers;
        try
        {
            var iface = new SP_DEVICE_INTERFACE_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVICE_INTERFACE_DATA>() };
            for (uint i = 0; SetupDiEnumDeviceInterfaces(set, IntPtr.Zero, ref guid, i, ref iface); i++)
            {
                var info = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
                var detail = Marshal.AllocHGlobal(2048);
                try
                {
                    Marshal.WriteInt32(detail, IntPtr.Size == 8 ? 8 : 6);
                    if (!SetupDiGetDeviceInterfaceDetail(set, ref iface, detail, 2048, out _, ref info)) continue;
                    if (!IsSameOrBelow(info.DevInst, devInst)) continue;
                    var path = Marshal.PtrToStringUni(detail + 4);
                    if (path is not null && DiskNumber(path) is { } n) numbers.Add(n);
                }
                finally { Marshal.FreeHGlobal(detail); }
            }
        }
        finally { SetupDiDestroyDeviceInfoList(set); }
        return numbers;
    }

    private static bool IsSameOrBelow(uint node, uint ancestor)
    {
        for (var depth = 0; depth < 32; depth++)
        {
            if (node == ancestor) return true;
            if (CM_Get_Parent(out var parent, node, 0) != CrSuccess) return false;
            node = parent;
        }
        return false;
    }

    // The disks a volume spans (IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS).
    private static List<uint> VolumeDiskNumbers(string volumePath)
    {
        var result = new List<uint>();
        using var h = CreateFile(volumePath, 0, FileShareReadWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
        if (h.IsInvalid) return result;
        var buf = new byte[8 + 24 * 16];
        if (!DeviceIoControl(h, IoctlVolumeGetVolumeDiskExtents, IntPtr.Zero, 0, buf, buf.Length, out _, IntPtr.Zero)) return result;
        var count = Math.Min(BitConverter.ToUInt32(buf, 0), 16u);
        for (var i = 0; i < count; i++) result.Add(BitConverter.ToUInt32(buf, 8 + 24 * i));
        return result;
    }

    private static uint? DiskNumber(string path)
    {
        using var h = CreateFile(path, 0, FileShareReadWrite, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
        if (h.IsInvalid) return null;
        var buf = new byte[12];
        return DeviceIoControl(h, IoctlStorageGetDeviceNumber, IntPtr.Zero, 0, buf, buf.Length, out _, IntPtr.Zero)
            ? BitConverter.ToUInt32(buf, 4)
            : null;
    }

    private sealed class Subscription : IDisposable
    {
        private readonly Action _changed;
        public readonly List<IntPtr> Handles = new();
        public readonly CmNotifyCallback Callback; // kept alive for the native side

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

    // --- interop ------------------------------------------------------------------------------

    private const uint DigcfPresent = 0x2, DigcfAllClasses = 0x4, DigcfDeviceInterface = 0x10;
    private const uint SpdrpDeviceDesc = 0x0, SpdrpHardwareId = 0x1, SpdrpCompatibleIds = 0x2, SpdrpService = 0x4,
        SpdrpClass = 0x7, SpdrpMfg = 0xB, SpdrpFriendlyName = 0xC;
    private const uint CrSuccess = 0, CrInvalidDevnode = 0x5, CrAccessDenied = 0x33, CrRemoveVetoed = 0x17, CrNotDisableable = 0x31;
    private const uint DnHasProblem = 0x400, CmProbDisabled = 22;
    private const uint CmLocateDevnodeNormal = 0, CmDisableUiNotOk = 0x4, CmRemoveUiNotOk = 0x1, CmRemoveNoRestart = 0x2;
    private const uint CmNotifyFilterTypeDeviceInterface = 0, CmNotifyFilterTypeDeviceInstance = 2, CmNotifyFilterFlagAllDeviceInstances = 0x2;
    private const uint FileShareReadWrite = 0x3, OpenExisting = 3, IoctlStorageGetDeviceNumber = 0x2D1080;
    private const uint GenericRead = 0x80000000, GenericWrite = 0x40000000;
    private const uint IoctlVolumeGetVolumeDiskExtents = 0x560000, FsctlLockVolume = 0x90018, FsctlDismountVolume = 0x90020;
    private static readonly IntPtr InvalidHandle = new(-1);
    private static readonly Guid GuidDevInterfaceUsbDevice = new("A5DCBF10-6530-11D2-901F-00C04FB951ED");
    private static readonly Guid GuidDevInterfaceDisk = new("53F56307-B6BF-11D0-94F2-00A0C91EFB8B");

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVINFO_DATA { public uint cbSize; public Guid ClassGuid; public uint DevInst; public IntPtr Reserved; }

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVICE_INTERFACE_DATA { public uint cbSize; public Guid InterfaceClassGuid; public uint Flags; public IntPtr Reserved; }

    // CM_NOTIFY_FILTER: the union is 400 bytes (WCHAR InstanceId[200]).
    [StructLayout(LayoutKind.Sequential, Size = 416)]
    private struct CM_NOTIFY_FILTER { public uint cbSize; public uint Flags; public uint FilterType; public uint Reserved; public Guid ClassGuid; }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint CmNotifyCallback(IntPtr hNotify, IntPtr context, uint action, IntPtr eventData, uint eventDataSize);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr SetupDiGetClassDevs(IntPtr classGuid, string? enumerator, IntPtr hwnd, uint flags);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr SetupDiGetClassDevs(ref Guid classGuid, string? enumerator, IntPtr hwnd, uint flags);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInfo(IntPtr set, uint index, ref SP_DEVINFO_DATA info);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInterfaces(IntPtr set, IntPtr info, ref Guid guid, uint index, ref SP_DEVICE_INTERFACE_DATA data);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool SetupDiGetDeviceInterfaceDetail(IntPtr set, ref SP_DEVICE_INTERFACE_DATA data, IntPtr detail, uint size, out uint required, ref SP_DEVINFO_DATA info);
    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool SetupDiGetDeviceRegistryProperty(IntPtr set, ref SP_DEVINFO_DATA info, uint property, out uint type, byte[] buffer, uint size, out uint required);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Get_Device_ID(uint devInst, char[] buffer, int length, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Get_Parent(out uint parent, uint devInst, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Get_DevNode_Status(out uint status, out uint problem, uint devInst, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    private static extern uint CM_Locate_DevNode(out uint devInst, string instanceId, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Disable_DevNode(uint devInst, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Enable_DevNode(uint devInst, uint flags);
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode, EntryPoint = "CM_Query_And_Remove_SubTreeW")]
    private static extern uint CM_Query_And_Remove_SubTree(uint devInst, out uint vetoType, char[] vetoName, int nameLength, uint flags);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Register_Notification(ref CM_NOTIFY_FILTER filter, IntPtr context, CmNotifyCallback callback, out IntPtr handle);
    [DllImport("cfgmgr32.dll")]
    private static extern uint CM_Unregister_Notification(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inBuf, int inSize, byte[]? outBuf, int outSize, out int returned, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FlushFileBuffers(SafeFileHandle h);
}
