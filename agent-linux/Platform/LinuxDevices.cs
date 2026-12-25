using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Platform;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// USB devices from sysfs, handed to the shared classifier in the id format
// it already understands (USB\VID_x&PID_y\serial), so rules, serial hashes
// and device keys mean the same on both platforms. Nothing is opened for I/O.
public sealed class LinuxUsbDeviceSource : IUsbDeviceSource
{
    private readonly string _sys;
    private readonly string _mountInfo;
    private readonly bool _allowAuthorization;
    private readonly object _lock = new();
    private Dictionary<string, string> _pathById = new(StringComparer.OrdinalIgnoreCase);

    public LinuxUsbDeviceSource(IOptions<LinuxAgentOptions> options) : this("/sys", "/proc/self/mountinfo", options.Value.AllowUsbAuthorization) { }

    internal LinuxUsbDeviceSource(string sys, string mountInfo, bool allowAuthorization)
    {
        _sys = sys;
        _mountInfo = mountInfo;
        _allowAuthorization = allowAuthorization;
    }

    private static string? Attr(string dir, string name)
    {
        try
        {
            var p = Path.Combine(dir, name);
            return File.Exists(p) ? File.ReadAllText(p).Trim() is { Length: > 0 } v ? v : null : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    private static string? DriverOf(string dir)
    {
        try { return new DirectoryInfo(Path.Combine(dir, "driver")).LinkTarget is { } t ? Path.GetFileName(t) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    // The storage drivers have Windows names in the shared contract.
    private static string? ServiceName(string? driver) => driver switch { "usb-storage" => "USBSTOR", "uas" => "UASPStor", _ => driver };

    private static string ClassId(string dir, string prefix) =>
        $@"USB\Class_{Attr(dir, prefix + "Class") ?? "00"}&SubClass_{Attr(dir, prefix + "SubClass") ?? "00"}&Prot_{Attr(dir, prefix + "Protocol") ?? "00"}";

    private sealed record Interface(string Number, string ClassId, string? Driver, string Dir, bool Off);

    private List<Interface> Interfaces(string root, string device, IEnumerable<string> names)
    {
        var present = names.Where(i => i.StartsWith(device + ":", StringComparison.Ordinal)).Order(StringComparer.Ordinal).Select(i =>
        {
            var d = Path.Combine(root, i);
            return new Interface(Attr(d, "bInterfaceNumber") ?? "00", ClassId(d, "bInterface"), DriverOf(d), d, Attr(d, "authorized") == "0");
        }).ToList();
        if (present.Count > 0) return present;
        // A de-authorized device has no interfaces in sysfs, but the kernel
        // keeps its descriptors. Without them a blocked stick would look like
        // an unknown device, be released, and be blocked again, for ever.
        try
        {
            var dir = Path.Combine(root, device);
            // Not File.ReadAllBytes: sysfs states a size larger than the
            // content, which that takes for a truncated file and throws.
            using var file = File.OpenRead(Path.Combine(dir, "descriptors"));
            using var raw = new MemoryStream();
            file.CopyTo(raw);
            return ParseInterfaces(raw.ToArray()).Select(x => new Interface(x.Number, x.ClassId, null, dir, true)).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return present; }
    }

    // Interface descriptors (type 4) of the first configuration, first
    // alternate setting: length, type, number, alternate, endpoints, class,
    // subclass, protocol.
    internal static IEnumerable<(string Number, string ClassId)> ParseInterfaces(byte[] raw)
    {
        var configurations = 0;
        for (var o = 0; o + 2 <= raw.Length && raw[o] >= 2 && o + raw[o] <= raw.Length; o += raw[o])
        {
            if (raw[o + 1] == 2 && ++configurations > 1) yield break;
            if (raw[o + 1] == 4 && raw[o] >= 9 && raw[o + 3] == 0)
                yield return (raw[o + 2].ToString("x2"), $@"USB\Class_{raw[o + 5]:x2}&SubClass_{raw[o + 6]:x2}&Prot_{raw[o + 7]:x2}");
        }
    }

    public UsbTreeSnapshot Snapshot()
    {
        var root = Path.Combine(_sys, "bus/usb/devices");
        if (!Directory.Exists(root)) return new UsbTreeSnapshot(Array.Empty<UsbDeviceNode>(), null, "no USB bus in sysfs");
        var names = Directory.EnumerateFileSystemEntries(root).Select(p => Path.GetFileName(p)!).ToList();
        var ids = new Dictionary<string, string>(); // sysfs name -> instance id
        var taken = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var n in names.Where(n => !n.Contains(':')).Order(StringComparer.Ordinal))
        {
            var dir = Path.Combine(root, n);
            string id;
            if (n.StartsWith("usb", StringComparison.Ordinal))
            {
                id = $@"USB\ROOT_HUB\port&{n}";
            }
            else
            {
                var head = $@"USB\VID_{(Attr(dir, "idVendor") ?? "0000").ToUpperInvariant()}&PID_{(Attr(dir, "idProduct") ?? "0000").ToUpperInvariant()}\";
                // '&' marks an id made from the port: no device-reported serial.
                var serial = UsbIdentifiers.Sanitize(Attr(dir, "serial"), 126);
                id = serial is null || serial.Contains('&') || serial.Contains('\\') ? $"{head}port&{n}" : head + serial;
                if (!taken.Add(id)) id = $"{head}port&{n}"; // two sticks with the same serial
            }
            taken.Add(id);
            ids[n] = id;
        }

        var nodes = new List<UsbDeviceNode>();
        var paths = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (n, id) in ids)
        {
            var dir = Path.Combine(root, n);
            var interfaces = Interfaces(root, n, names);
            var isRoot = n.StartsWith("usb", StringComparison.Ordinal);
            var composite = !isRoot && interfaces.Count > 1;
            var vid = Attr(dir, "idVendor")?.ToUpperInvariant();
            var pid = Attr(dir, "idProduct")?.ToUpperInvariant();
            var hardware = isRoot || vid is null || pid is null ? Array.Empty<string>() : new[] { $@"USB\VID_{vid}&PID_{pid}&REV_{Attr(dir, "bcdDevice") ?? "0000"}" };
            // Class 00 means "see the interface".
            var single = !composite && interfaces.Count == 1 ? interfaces[0] : null;
            var classId = Attr(dir, "bDeviceClass") is "00" or null && single is not null ? single.ClassId : ClassId(dir, "bDevice");
            var disabled = Attr(dir, "authorized") == "0";
            paths[id] = dir;
            nodes.Add(new UsbDeviceNode(id, ParentOf(n) is { } parent && ids.TryGetValue(parent, out var pidd) ? pidd : null,
                hardware, composite ? new[] { @"USB\COMPOSITE", classId } : new[] { classId },
                isRoot ? "usbhub" : ServiceName(single?.Driver), null, Attr(dir, "product"), Attr(dir, "manufacturer"), disabled ? 22 : 0, disabled));
            if (!composite) continue;
            foreach (var i in interfaces)
            {
                var iid = $@"USB\VID_{vid ?? "0000"}&PID_{pid ?? "0000"}&MI_{i.Number.ToUpperInvariant()}\port&{n}&{i.Number}";
                paths[iid] = i.Dir;
                nodes.Add(new UsbDeviceNode(iid, id, Array.Empty<string>(), new[] { i.ClassId }, ServiceName(i.Driver), null, null, null, i.Off ? 22 : 0, i.Off));
            }
        }
        // The disk(s) behind "/": a child node of the USB device they hang on.
        var systemDisks = SystemDiskIds(ids, nodes, out var error);
        lock (_lock) _pathById = paths;
        return new UsbTreeSnapshot(nodes, systemDisks, error);
    }

    // "1-1.2" -> "1-1", "1-1" -> "usb1".
    internal static string? ParentOf(string name)
    {
        if (name.StartsWith("usb", StringComparison.Ordinal)) return null;
        var dot = name.LastIndexOf('.');
        return dot > 0 ? name[..dot] : "usb" + name.Split('-')[0];
    }

    private HashSet<string>? SystemDiskIds(Dictionary<string, string> ids, List<UsbDeviceNode> nodes, out string? error)
    {
        error = null;
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var root = File.ReadLines(_mountInfo).Select(l => l.Split(' ')).Last(f => f.Length > 4 && f[4] == "/")[2];
            foreach (var disk in PhysicalPaths(root, 0))
            {
                var port = disk.Split('/').LastOrDefault(ids.ContainsKey);
                if (port is null) continue;
                var id = $@"USBSTOR\SYSTEM\port&{port}";
                nodes.Add(new UsbDeviceNode(id, ids[port], Array.Empty<string>(), Array.Empty<string>(), null, "DiskDrive", null, null, 0, false));
                result.Add(id);
            }
            return result;
        }
        catch (Exception ex)
        {
            // Unknown, so nothing that stores data may be switched off.
            error = "system disk check failed: " + ex.GetType().Name;
            return null;
        }
    }

    // Through device-mapper / RAID layers (LVM, LUKS) down to the disks.
    private IEnumerable<string> PhysicalPaths(string majorMinor, int depth)
    {
        if (majorMinor.StartsWith("0:", StringComparison.Ordinal)) throw new IOException("the root file system has no block device");
        var link = Path.Combine(_sys, "dev/block", majorMinor);
        var real = new DirectoryInfo(link).ResolveLinkTarget(true)?.FullName ?? throw new IOException("block device not in sysfs");
        var slaves = Path.Combine(real, "slaves");
        var below = depth < 8 && Directory.Exists(slaves) ? Directory.EnumerateFileSystemEntries(slaves).Select(s => File.ReadAllText(Path.Combine(s, "dev")).Trim()).ToList() : new List<string>();
        return below.Count == 0 ? new[] { real } : below.SelectMany(b => PhysicalPaths(b, depth + 1)).ToList();
    }

    public IDisposable? Subscribe(Action changed, out string? error) => UeventSubscription.Open("usb", changed, out error);

    public UsbControlResult Disable(string instanceId) => Authorize(instanceId, "0");
    public UsbControlResult Enable(string instanceId) => Authorize(instanceId, "1");

    // The kernel's own switch: authorized=0 takes the device away from its
    // drivers until it is set back or replugged.
    private UsbControlResult Authorize(string instanceId, string value)
    {
        if (!_allowAuthorization) return new(false, 0, "USB authorization is switched off on this endpoint (Agent:Linux:AllowUsbAuthorization)");
        string? dir;
        lock (_lock) _pathById.TryGetValue(instanceId, out dir);
        if (dir is null || !Directory.Exists(dir)) return new(false, 0, "device not found");
        try
        {
            File.WriteAllText(Path.Combine(dir, "authorized"), value);
            return new(true, 0, value == "0" ? "de-authorized in the kernel" : "authorized");
        }
        catch (UnauthorizedAccessException)
        {
            return new(false, 13, "permission denied: the service may not write the device's authorized attribute");
        }
        catch (IOException ex)
        {
            return new(false, 5, "the kernel refused: " + ex.GetType().Name);
        }
    }

    public (bool Present, bool Disabled, int ProblemCode) Status(string instanceId)
    {
        string? dir;
        lock (_lock) _pathById.TryGetValue(instanceId, out dir);
        if (dir is null || !Directory.Exists(dir)) return (false, false, 0);
        var off = Attr(dir, "authorized") == "0";
        return (true, off, off ? 22 : 0);
    }
}

// Kernel uevents (what udev itself listens to), as a "look again" signal.
public sealed class UeventSubscription : IDisposable
{
    private readonly int _fd;
    private readonly Thread _thread;
    private volatile bool _stop;

    private UeventSubscription(int fd, string subsystem, Action changed)
    {
        _fd = fd;
        var needle = "SUBSYSTEM=" + subsystem;
        _thread = new Thread(() =>
        {
            var buffer = new byte[16 * 1024];
            while (!_stop)
            {
                if (!Native.WaitReadable(_fd, 500)) continue;
                var n = (int)Native.read(_fd, buffer, buffer.Length);
                // n < 0: messages were lost; look again to be safe.
                if (n > 0 && !Encoding.ASCII.GetString(buffer, 0, n).Split('\0').Contains(needle)) continue;
                try { changed(); } catch (Exception) { /* the periodic rescan still runs */ }
                if (n < 0) Thread.Sleep(200);
            }
            Native.close(_fd);
        }) { IsBackground = true, Name = "uevent" };
        _thread.Start();
    }

    public static IDisposable? Open(string subsystem, Action changed, out string? error)
    {
        error = null;
        try
        {
            const int afNetlink = 16, sockDgram = 2, kobjectUevent = 15;
            var fd = Native.socket(afNetlink, sockDgram | Native.CloExec | Native.NonBlock, kobjectUevent);
            if (fd < 0) { error = $"no uevent socket (errno {Marshal.GetLastPInvokeError()}); devices are found by the periodic rescan"; return null; }
            var address = new byte[12]; // sockaddr_nl: family, pad, pid 0, groups 1 (kernel)
            address[0] = afNetlink;
            address[8] = 1;
            if (Native.bind(fd, address, address.Length) == 0) return new UeventSubscription(fd, subsystem, changed);
            error = $"uevents not available (errno {Marshal.GetLastPInvokeError()}); devices are found by the periodic rescan";
            Native.close(fd);
            return null;
        }
        catch (Exception ex)
        {
            error = "uevents not available: " + ex.GetType().Name;
            return null;
        }
    }

    public void Dispose()
    {
        _stop = true;
        if (Thread.CurrentThread != _thread) _thread.Join(2000);
    }
}

// USB events say where the metadata really came from.
public sealed class LinuxUsbEventSink : IUsbEventSink
{
    private readonly IUsbEventSink _inner;
    public LinuxUsbEventSink(IUsbEventSink inner) => _inner = inner;
    public void Enqueue(UsbDeviceEventItem item) => _inner.Enqueue(item with { Device = item.Device with { MetadataSource = "linux_sysfs" } });
}

// Paired devices as BlueZ knows them (D-Bus ObjectManager, read with
// busctl). Observation only: no scan is started, no key is read, nothing is
// disconnected or unpaired, and a pairing cannot be stopped beforehand.
public sealed class BlueZDeviceSource : IBluetoothDeviceSource
{
    private readonly Func<(string? Json, string? Error)> _read;

    public BlueZDeviceSource() : this(() =>
    {
        // Asking a stopped service over D-Bus would start it.
        var active = SystemTool.Run("/usr/bin/systemctl", new[] { "is-active", "bluetooth.service" }, out _);
        if (active?.Trim() != "active") return (null, "BlueZ (bluetooth.service) is not running");
        var json = SystemTool.Run("/usr/bin/busctl", new[] { "--system", "--json=short", "call", "org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects" }, out var error);
        return (json, error);
    }) { }

    internal BlueZDeviceSource(Func<(string? Json, string? Error)> read) => _read = read;

    public string? LastError { get; private set; }

    public BluetoothSnapshot Snapshot()
    {
        var (json, error) = _read();
        BluetoothSnapshot result;
        try
        {
            result = json is null ? new(Array.Empty<BluetoothDeviceRecord>(), false, error ?? "BlueZ unavailable") : Parse(json);
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException)
        {
            result = new(Array.Empty<BluetoothDeviceRecord>(), false, "unexpected BlueZ answer");
        }
        LastError = result.Error;
        return result;
    }

    internal static BluetoothSnapshot Parse(string json)
    {
        using var doc = JsonDocument.Parse(json);
        var devices = new List<BluetoothDeviceRecord>();
        var radio = false;
        foreach (var obj in doc.RootElement.GetProperty("data")[0].EnumerateObject())
        {
            if (obj.Value.TryGetProperty("org.bluez.Adapter1", out _)) radio = true;
            if (!obj.Value.TryGetProperty("org.bluez.Device1", out var d)) continue;
            JsonElement? P(string n) => d.TryGetProperty(n, out var v) ? v.GetProperty("data") : null;
            var paired = P("Paired")?.GetBoolean();
            if (paired != true) continue; // merely seen nearby
            var address = P("Address")?.GetString()?.Replace(":", "").ToUpperInvariant();
            var cod = P("Class")?.GetUInt32();
            // A class of device exists only for Classic; a random address only for LE.
            var transport = cod is not null ? BluetoothTransports.Classic
                : P("AddressType")?.GetString() == "random" ? BluetoothTransports.LowEnergy : BluetoothTransports.Unknown;
            var (vid, source, pid) = Modalias(P("Modalias")?.GetString());
            devices.Add(new BluetoothDeviceRecord(null, address?.Length == 12 ? address : null, transport, P("Name")?.GetString(), cod,
                P("UUIDs")?.EnumerateArray().Select(u => u.GetString()!.ToLowerInvariant()).Take(64).ToList() ?? new List<string>(),
                vid, source, pid, paired, P("Connected")?.GetBoolean(), false, new[] { "bluez_dbus" }, Array.Empty<string>()));
        }
        return new BluetoothSnapshot(devices, radio);
    }

    // "bluetooth:v004Cp2002d0100" (Bluetooth SIG) or "usb:v046DpB342d0000".
    internal static (string? Vid, string? Source, string? Pid) Modalias(string? m)
    {
        var x = System.Text.RegularExpressions.Regex.Match(m ?? "", "^(bluetooth|usb):v([0-9A-F]{4})p([0-9A-F]{4})");
        return x.Success ? (x.Groups[2].Value.ToLowerInvariant(), x.Groups[1].Value == "usb" ? "usb_if" : "bluetooth_sig", x.Groups[3].Value.ToLowerInvariant()) : (null, null, null);
    }

    public IDisposable? Subscribe(Action changed, out string? error) => UeventSubscription.Open("bluetooth", changed, out error);

    private static readonly BluetoothControlResult No = new(false, "Bluetooth remediation is not implemented on Linux");
    public BluetoothControlResult DisableNode(string instanceId) => No;
    public BluetoothControlResult EnableNode(string instanceId) => No;
    public (bool Present, bool Disabled) NodeStatus(string instanceId) => (false, false);
    public BluetoothControlResult RemovePairing(string address) => No;
}
