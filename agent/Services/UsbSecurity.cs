using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services.Policy;

namespace EndpointDlp.Agent.Services;

// USB device security: inventory, identification, per-device / per-class
// policy, and per-device enforcement. This file is the pure part (no Windows
// calls): the device tree Windows reports (UsbDeviceNode, from
// IUsbDeviceSource) is turned into physical devices with their interfaces
// (UsbDeviceClassifier), evaluated against the policy (UsbPolicyEvaluator),
// and turned into an enforcement plan that never touches essential devices
// (UsbEnforcementPlanner). UsbDeviceMonitor drives it; WindowsUsbDeviceSource
// talks to SetupAPI / CfgMgr32.

public static class UsbPolicyTypes
{
    public const string MonitorUsbDevices = "monitor_usb_devices";
    public const string BlockUsbDevices = "block_usb_devices";
    // Legacy, unchanged: disables the USBSTOR driver (every USBSTOR-backed
    // storage device, before it enumerates). See WindowsUsbStorageEnforcer.
    public const string LegacyBlockUsbStorage = "block_usb_storage";
}

// Interface / device classes, from the USB class code Windows records in the
// compatible IDs ("USB\Class_08&SubClass_06&Prot_50"). Never from the name.
public static class UsbClasses
{
    public const string MassStorage = "mass_storage";        // 08
    public const string Hid = "hid";                         // 03
    public const string Communication = "communication";     // 02 CDC control, 0A CDC data
    public const string Hub = "hub";                         // 09
    public const string Audio = "audio";                     // 01
    public const string Video = "video";                     // 0E
    public const string Image = "image";                     // 06 (PTP; many phones' MTP)
    public const string Printer = "printer";                 // 07
    public const string SmartCard = "smart_card";            // 0B
    public const string WirelessController = "wireless_controller"; // E0 (Bluetooth radios)
    public const string VendorSpecific = "vendor_specific";  // FF
    public const string Other = "other";                     // any other class code
    public const string Composite = "composite";             // device-level only: see interfaces
    public const string Unknown = "unknown";                 // no class code recorded

    public static readonly IReadOnlyList<string> PolicyClasses = new[]
    {
        MassStorage, Hid, Communication, Hub, Audio, Video, Image, Printer, SmartCard, WirelessController, VendorSpecific, Other, Unknown,
    };

    // Never disabled by class or device rules: user input, hubs (they host
    // unrelated devices) and Bluetooth radios (they host wireless keyboards).
    public static readonly IReadOnlySet<string> Protected = new HashSet<string> { Hid, Hub, WirelessController };

    public static string FromCode(string? code) => code?.ToUpperInvariant() switch
    {
        null or "" => Unknown,
        "08" => MassStorage,
        "03" => Hid,
        "02" or "0A" => Communication,
        "09" => Hub,
        "01" => Audio,
        "0E" => Video,
        "06" => Image,
        "07" => Printer,
        "0B" => SmartCard,
        "E0" => WirelessController,
        "FF" => VendorSpecific,
        "00" => Composite,
        _ => Other,
    };
}

public static class UsbEventTypes
{
    public const string Discovered = "discovered";
    public const string Connected = "connected";
    public const string Removed = "removed";
    public const string MetadataUpdated = "metadata_updated";
    public const string PolicyApplied = "policy_applied";
}

public static class UsbActions
{
    public const string Allow = "allow";
    public const string Alert = "alert";
    public const string Block = "block";
    public static readonly IReadOnlyList<string> All = new[] { Allow, Alert, Block };
}

public static class UsbDecisionReasons
{
    public const string BlockedDeviceRule = "blocked_device_rule";
    public const string AllowedDeviceRule = "allowed_device_rule";
    public const string BlockedClass = "blocked_class";
    public const string AllowedClass = "allowed_class";
    public const string UnknownDevice = "unknown_device";
    public const string LegacyUsbStor = "legacy_usbstor_driver";
    public const string DefaultAllow = "default_allow";
    public const string NotMonitored = "not_monitored";
}

public static class UsbEnforcementStatuses
{
    public const string NotRequested = "not_requested";            // allowed, or monitoring only
    public const string DisabledConfirmed = "disabled_confirmed";  // Windows reports the target(s) disabled
    public const string AlreadyDisabled = "already_disabled";
    public const string DisableUnconfirmed = "disable_unconfirmed";// call succeeded, status not "disabled" (e.g. reboot pending)
    public const string DisableFailed = "disable_failed";
    public const string ProtectedEssential = "protected_essential";// block decided, target is essential: not disabled
    public const string Unsupported = "unsupported";               // nothing safe to disable
    public const string LegacyDriverDisabled = "legacy_driver_disabled"; // USBSTOR driver off (block_usb_storage)
    public const string LegacyNotCovered = "legacy_not_covered";   // block_usb_storage on, but storage is not USBSTOR-backed
    public const string Restored = "restored";                     // previously disabled by the agent, re-enabled
    public const string RestoreFailed = "restore_failed";
}

public static class UsbSerialStatuses
{
    public const string DeviceReported = "device_reported";   // the device reports a serial (instance id suffix)
    public const string NotReported = "not_reported";         // Windows-generated instance id: no serial
    public const string Unavailable = "unavailable";          // no instance id parsed
}

public static class UsbMetadataStatuses
{
    public const string Complete = "complete";
    public const string Partial = "partial";
    public const string Unavailable = "unavailable";
}

public static class UsbStorageDrivers
{
    public const string UsbStor = "usbstor";   // Bulk-Only Transport (USBSTOR.SYS)
    public const string UaspStor = "uaspstor"; // USB Attached SCSI (UASPStor.sys)
    public const string Other = "other";
}

// One node of the Windows device tree under a USB controller, as reported
// by SetupAPI / CfgMgr32. Strings come from the device and its driver: they
// are length-limited and sanitized before use.
public sealed record UsbDeviceNode(
    string InstanceId,
    string? ParentInstanceId,
    IReadOnlyList<string> HardwareIds,
    IReadOnlyList<string> CompatibleIds,
    string? Service,
    string? SetupClass,
    string? FriendlyName,
    string? Manufacturer,
    int ProblemCode,
    bool IsDisabled);

public sealed record UsbTreeSnapshot(
    IReadOnlyList<UsbDeviceNode> Nodes,
    // Device instance ids backing the system (Windows) volume. Null when the
    // check itself failed -- storage enforcement is then refused.
    IReadOnlySet<string>? SystemDiskInstanceIds,
    string? Error = null);

public sealed record UsbInterface(
    string InstanceId,
    int? Number,
    string Class,
    string? ClassCode,
    string? SubclassCode,
    string? ProtocolCode,
    string? Service,
    bool Essential,
    string? StorageDriver,
    bool IsDisabled);

// A physical USB device (one USB\VID_x&PID_y\... node, or a hub), with its
// interfaces. Single-function devices have one implicit interface: the
// device node itself.
public sealed record UsbDevice(
    string InstanceId,
    string DeviceKey,
    string? ParentInstanceId,
    string? VendorId,
    string? ProductId,
    string? Revision,
    string SerialStatus,
    string? SerialHash,
    string? SerialSuffix,
    string DeviceClass,
    IReadOnlyList<UsbInterface> Interfaces,
    bool IsComposite,
    bool IsHub,
    string? FriendlyName,
    string? Manufacturer,
    string? Service,
    string? SetupClass,
    string? StorageDriver,
    bool IsSystemDisk,
    bool SystemDiskUnknown,
    IReadOnlyList<string> EssentialReasons,
    int ProblemCode,
    bool IsDisabled,
    string MetadataStatus,
    IReadOnlyList<string> MetadataErrors)
{
    public bool Essential => EssentialReasons.Count > 0;
    public IReadOnlyList<string> Classes => Interfaces.Select(i => i.Class).Distinct().OrderBy(c => c, StringComparer.Ordinal).ToList();
    public bool HasIdentity => VendorId is not null && ProductId is not null;

    // What changes when metadata is "updated" (not the decision).
    public string Fingerprint => string.Join("|", VendorId, ProductId, Revision, SerialStatus, DeviceClass, string.Join(",", Classes),
        StorageDriver, IsSystemDisk, string.Join(",", EssentialReasons), Service, MetadataStatus, FriendlyName);
}

public static partial class UsbIdentifiers
{
    [GeneratedRegex(@"^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})(?:&REV_([0-9A-F]{4}))?(?:&MI_([0-9A-F]{2}))?", RegexOptions.IgnoreCase)]
    private static partial Regex HardwareIdRegex();

    [GeneratedRegex(@"^USB\\Class_([0-9A-F]{2})(?:&SubClass_([0-9A-F]{2}))?(?:&Prot_([0-9A-F]{2}))?$", RegexOptions.IgnoreCase)]
    private static partial Regex ClassIdRegex();

    [GeneratedRegex(@"^USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}&MI_([0-9A-F]{2})\\", RegexOptions.IgnoreCase)]
    private static partial Regex InterfaceInstanceRegex();

    public static (string? Vid, string? Pid, string? Rev, string? Mi) ParseHardwareIds(IEnumerable<string> ids)
    {
        foreach (var id in ids)
        {
            var m = HardwareIdRegex().Match(id);
            if (m.Success)
                return (m.Groups[1].Value.ToLowerInvariant(), m.Groups[2].Value.ToLowerInvariant(),
                    m.Groups[3].Success ? m.Groups[3].Value.ToLowerInvariant() : null,
                    m.Groups[4].Success ? m.Groups[4].Value.ToLowerInvariant() : null);
        }
        return (null, null, null, null);
    }

    // The most specific class id ("Class_08&SubClass_06&Prot_50" over "Class_08").
    public static (string? Class, string? SubClass, string? Protocol) ParseClass(IEnumerable<string> compatibleIds)
    {
        (string?, string?, string?) best = (null, null, null);
        var bestScore = -1;
        foreach (var id in compatibleIds)
        {
            var m = ClassIdRegex().Match(id);
            if (!m.Success) continue;
            var score = (m.Groups[2].Success ? 1 : 0) + (m.Groups[3].Success ? 1 : 0);
            if (score <= bestScore) continue;
            bestScore = score;
            best = (m.Groups[1].Value.ToUpperInvariant(), m.Groups[2].Success ? m.Groups[2].Value.ToUpperInvariant() : null,
                m.Groups[3].Success ? m.Groups[3].Value.ToUpperInvariant() : null);
        }
        return best;
    }

    public static bool IsUsbDeviceNode(string instanceId) =>
        instanceId.StartsWith(@"USB\", StringComparison.OrdinalIgnoreCase) && !InterfaceInstanceRegex().IsMatch(instanceId);

    public static int? InterfaceNumber(string instanceId)
    {
        var m = InterfaceInstanceRegex().Match(instanceId);
        return m.Success ? Convert.ToInt32(m.Groups[1].Value, 16) : null;
    }

    // Windows uses the device's serial number as the last segment of the
    // instance id when the device reports one; otherwise it generates a
    // port-based id that always contains '&' (e.g. "5&1a2b3c4d&0&2").
    public static (string Status, string? Serial) SerialOf(string instanceId)
    {
        var slash = instanceId.LastIndexOf('\\');
        if (slash < 0 || slash == instanceId.Length - 1) return (UsbSerialStatuses.Unavailable, null);
        var suffix = instanceId[(slash + 1)..];
        if (suffix.Contains('&')) return (UsbSerialStatuses.NotReported, null);
        var serial = Sanitize(suffix, 126);
        return serial is null ? (UsbSerialStatuses.Unavailable, null) : (UsbSerialStatuses.DeviceReported, serial);
    }

    public static string DeviceKey(string instanceId) => "dev-" + Hash("usb-device:" + instanceId.ToUpperInvariant(), 24);

    // Same function in the manager (lib/usbSecurity.js serialHash): rules
    // store this hash, never the serial.
    public static string SerialHash(string vid, string pid, string serial) =>
        Hash($"usb-serial:{vid.ToUpperInvariant()}:{pid.ToUpperInvariant()}:{serial.Trim().ToUpperInvariant()}", 32);

    public static string SerialSuffix(string serial) => serial.Length <= 4 ? new string('*', serial.Length) : "…" + serial[^4..];

    private static string Hash(string s, int hexChars) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..hexChars].ToLowerInvariant();

    // Device-provided strings: printable characters only, trimmed, bounded.
    public static string? Sanitize(string? raw, int max)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var sb = new StringBuilder(Math.Min(raw.Length, max));
        foreach (var ch in raw)
        {
            if (sb.Length >= max) break;
            if (!char.IsControl(ch) && ch != '�') sb.Append(ch);
        }
        var v = sb.ToString().Trim();
        return v.Length == 0 ? null : v;
    }
}

public static class UsbDeviceClassifier
{
    // Builds physical devices from a device-tree snapshot. Devices are the
    // USB\ device nodes (interfaces MI_xx are folded into their parent);
    // descendants (HID collections, USBSTOR / SCSI disks) only add evidence.
    public static IReadOnlyList<UsbDevice> Build(UsbTreeSnapshot snapshot)
    {
        var byId = new Dictionary<string, UsbDeviceNode>(StringComparer.OrdinalIgnoreCase);
        foreach (var n in snapshot.Nodes) byId.TryAdd(n.InstanceId, n);
        var children = snapshot.Nodes.Where(n => n.ParentInstanceId is not null)
            .GroupBy(n => n.ParentInstanceId!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        List<UsbDeviceNode> ChildrenOf(string id) => children.TryGetValue(id, out var c) ? c : new List<UsbDeviceNode>();
        // A device's own functions: descendants up to (not into) the next
        // USB device -- a hub's evidence must not include what is plugged
        // into it.
        IEnumerable<UsbDeviceNode> Descendants(string id)
        {
            var stack = new Stack<UsbDeviceNode>(ChildrenOf(id));
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            while (stack.Count > 0)
            {
                var n = stack.Pop();
                if (UsbIdentifiers.IsUsbDeviceNode(n.InstanceId) || !seen.Add(n.InstanceId)) continue;
                yield return n;
                foreach (var c in ChildrenOf(n.InstanceId)) stack.Push(c);
            }
        }

        var devices = new List<UsbDevice>();
        foreach (var node in snapshot.Nodes.Where(n => UsbIdentifiers.IsUsbDeviceNode(n.InstanceId)))
        {
            var errors = new List<string>();
            var (vid, pid, rev, _) = UsbIdentifiers.ParseHardwareIds(node.HardwareIds);
            var isRootHub = node.InstanceId.StartsWith(@"USB\ROOT_HUB", StringComparison.OrdinalIgnoreCase);
            if (vid is null && !isRootHub) errors.Add("vendor/product id not in the hardware ids");
            var (devClassCode, devSub, devProt) = UsbIdentifiers.ParseClass(node.CompatibleIds);
            var isComposite = node.CompatibleIds.Any(c => c.Equals(@"USB\COMPOSITE", StringComparison.OrdinalIgnoreCase))
                || string.Equals(node.Service, "usbccgp", StringComparison.OrdinalIgnoreCase);
            var isHub = isRootHub || devClassCode == "09"
                || node.Service is { } svc && (svc.Equals("usbhub", StringComparison.OrdinalIgnoreCase) || svc.StartsWith("USBHUB", StringComparison.OrdinalIgnoreCase));

            var descendants = Descendants(node.InstanceId).ToList();
            var interfaces = new List<UsbInterface>();
            if (isComposite)
            {
                foreach (var child in ChildrenOf(node.InstanceId).Where(c => UsbIdentifiers.InterfaceNumber(c.InstanceId) is not null)
                             .OrderBy(c => UsbIdentifiers.InterfaceNumber(c.InstanceId)))
                {
                    interfaces.Add(InterfaceOf(child, Descendants(child.InstanceId).ToList()));
                }
                if (interfaces.Count == 0) errors.Add("composite device with no interface records");
            }
            else
            {
                var cls = isHub ? UsbClasses.Hub : UsbClasses.FromCode(devClassCode);
                if (cls == UsbClasses.Composite) cls = UsbClasses.Unknown; // class 00 without composite driver
                interfaces.Add(InterfaceOf(node, descendants, cls, devClassCode, devSub, devProt));
            }
            if (interfaces.All(i => i.Class == UsbClasses.Unknown)) errors.Add("no USB class code recorded");

            var storage = interfaces.Select(i => i.StorageDriver).FirstOrDefault(d => d is not null);
            var sysIds = snapshot.SystemDiskInstanceIds;
            var isSystemDisk = sysIds is not null && descendants.Any(d => sysIds.Contains(d.InstanceId));
            var systemDiskUnknown = sysIds is null && storage is not null;

            var essential = new List<string>();
            if (isHub) essential.Add("hub");
            if (interfaces.Any(i => i.Class == UsbClasses.Hid) || descendants.Any(d => IsInputNode(d))) essential.Add("input_device");
            if (interfaces.Any(i => i.Class == UsbClasses.WirelessController)) essential.Add("wireless_controller");
            if (isSystemDisk) essential.Add("system_disk");

            var (serialStatus, serial) = isRootHub ? (UsbSerialStatuses.NotReported, null) : UsbIdentifiers.SerialOf(node.InstanceId);
            var serialHash = serial is not null && vid is not null && pid is not null ? UsbIdentifiers.SerialHash(vid, pid, serial) : null;

            var status = vid is null && !isRootHub ? UsbMetadataStatuses.Unavailable
                : errors.Count > 0 ? UsbMetadataStatuses.Partial
                : UsbMetadataStatuses.Complete;
            devices.Add(new UsbDevice(
                node.InstanceId,
                UsbIdentifiers.DeviceKey(node.InstanceId),
                node.ParentInstanceId,
                vid, pid, rev,
                serialStatus, serialHash, serial is null ? null : UsbIdentifiers.SerialSuffix(serial),
                isHub ? UsbClasses.Hub : isComposite ? UsbClasses.Composite : interfaces[0].Class,
                interfaces,
                isComposite, isHub,
                UsbIdentifiers.Sanitize(node.FriendlyName, 128),
                UsbIdentifiers.Sanitize(node.Manufacturer, 128),
                UsbIdentifiers.Sanitize(node.Service, 64),
                UsbIdentifiers.Sanitize(node.SetupClass, 64),
                storage,
                isSystemDisk, systemDiskUnknown,
                essential,
                node.ProblemCode, node.IsDisabled,
                status, errors));
        }
        return devices;
    }

    private static UsbInterface InterfaceOf(UsbDeviceNode node, List<UsbDeviceNode> descendants,
        string? cls = null, string? code = null, string? sub = null, string? prot = null)
    {
        if (cls is null)
        {
            (code, sub, prot) = UsbIdentifiers.ParseClass(node.CompatibleIds);
            cls = UsbClasses.FromCode(code);
            if (cls == UsbClasses.Composite) cls = UsbClasses.Unknown;
        }
        var storage = cls == UsbClasses.MassStorage || IsStorageService(node.Service) || descendants.Any(d => IsStorageService(d.Service) || IsDiskNode(d))
            ? StorageDriverOf(node, descendants)
            : null;
        if (storage is not null && cls == UsbClasses.Unknown) cls = UsbClasses.MassStorage;
        var essential = UsbClasses.Protected.Contains(cls) || descendants.Any(IsInputNode);
        return new UsbInterface(node.InstanceId, UsbIdentifiers.InterfaceNumber(node.InstanceId), cls, code, sub, prot,
            UsbIdentifiers.Sanitize(node.Service, 64), essential, storage, node.IsDisabled);
    }

    private static bool IsStorageService(string? s) =>
        s is not null && (s.Equals("USBSTOR", StringComparison.OrdinalIgnoreCase) || s.Equals("UASPStor", StringComparison.OrdinalIgnoreCase));

    private static bool IsDiskNode(UsbDeviceNode n) =>
        n.InstanceId.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase)
        || string.Equals(n.SetupClass, "DiskDrive", StringComparison.OrdinalIgnoreCase);

    // Keyboards / mice / other HID input below a node.
    private static bool IsInputNode(UsbDeviceNode n) =>
        n.InstanceId.StartsWith(@"HID\", StringComparison.OrdinalIgnoreCase)
        || n.SetupClass is { } c && (c.Equals("Keyboard", StringComparison.OrdinalIgnoreCase) || c.Equals("Mouse", StringComparison.OrdinalIgnoreCase)
                                     || c.Equals("HIDClass", StringComparison.OrdinalIgnoreCase));

    // USBSTOR vs UASPStor, from the function driver of the storage node.
    private static string StorageDriverOf(UsbDeviceNode node, List<UsbDeviceNode> descendants)
    {
        foreach (var s in new[] { node.Service }.Concat(descendants.Select(d => d.Service)))
        {
            if (s is null) continue;
            if (s.Equals("UASPStor", StringComparison.OrdinalIgnoreCase)) return UsbStorageDrivers.UaspStor;
            if (s.Equals("USBSTOR", StringComparison.OrdinalIgnoreCase)) return UsbStorageDrivers.UsbStor;
        }
        if (descendants.Any(d => d.InstanceId.StartsWith(@"USBSTOR\", StringComparison.OrdinalIgnoreCase))) return UsbStorageDrivers.UsbStor;
        return UsbStorageDrivers.Other;
    }
}

// ------------------------------------------------------------------------------------------
// Rules and settings
// ------------------------------------------------------------------------------------------

public static partial class UsbDeviceRule
{
    [GeneratedRegex(@"^(?:(?<vid>[0-9a-f]{4})(?::(?<pid>[0-9a-f]{4})(?::sn-(?<sn>[0-9a-f]{32}))?)?|dev-(?<dev>[0-9a-f]{24}))$")]
    private static partial Regex RuleRegex();

    public static string? Normalize(string? raw)
    {
        var v = raw?.Trim().ToLowerInvariant();
        return v is not null && RuleRegex().IsMatch(v) ? v : null;
    }

    // Matching never treats missing metadata as a match: a vendor:product
    // rule needs both ids, a serial rule needs a device-reported serial.
    public static bool Matches(string rule, UsbDevice d)
    {
        var m = RuleRegex().Match(rule);
        if (!m.Success) return false;
        if (m.Groups["dev"].Success) return d.DeviceKey == "dev-" + m.Groups["dev"].Value;
        if (d.VendorId != m.Groups["vid"].Value) return false;
        if (!m.Groups["pid"].Success) return true;
        if (d.ProductId != m.Groups["pid"].Value) return false;
        if (!m.Groups["sn"].Success) return true;
        return d.SerialStatus == UsbSerialStatuses.DeviceReported && d.SerialHash == m.Groups["sn"].Value;
    }

    // More specific rules are reported first when several match.
    public static int Specificity(string rule) => rule.StartsWith("dev-") ? 4 : rule.Contains(":sn-") ? 3 : rule.Contains(':') ? 2 : 1;
}

public sealed record UsbSecuritySettings(
    IReadOnlyList<string> AllowedDevices,
    IReadOnlyList<string> BlockedDevices,
    IReadOnlySet<string> AllowedClasses,
    IReadOnlySet<string> BlockedClasses,
    string UnknownDeviceAction,
    bool ApplyToConnectedDevices)
{
    public const int MaxRules = 500;
    public static readonly UsbSecuritySettings Default = From(null, null);

    // Keys from the blocking policy's config win, then the monitoring one's.
    public static UsbSecuritySettings From(UsbConfig? blocking, UsbConfig? monitoring)
    {
        List<string>? Pick(Func<UsbConfig, List<string>?> get) => (blocking is null ? null : get(blocking)) ?? (monitoring is null ? null : get(monitoring));
        IReadOnlyList<string> Rules(Func<UsbConfig, List<string>?> get) =>
            (Pick(get) ?? new List<string>()).Select(UsbDeviceRule.Normalize).OfType<string>().Distinct().Take(MaxRules).ToList();
        IReadOnlySet<string> Classes(Func<UsbConfig, List<string>?> get, bool blockable) =>
            (Pick(get) ?? new List<string>()).Select(c => c?.Trim().ToLowerInvariant())
                .Where(c => c is not null && UsbClasses.PolicyClasses.Contains(c) && (!blockable || !UsbClasses.Protected.Contains(c)))
                .Select(c => c!).ToHashSet();
        var unknown = blocking?.UnknownDeviceAction ?? monitoring?.UnknownDeviceAction;
        return new UsbSecuritySettings(
            Rules(c => c.AllowedDevices),
            Rules(c => c.BlockedDevices),
            Classes(c => c.AllowedClasses, blockable: false),
            Classes(c => c.BlockedClasses, blockable: true),
            unknown is not null && UsbActions.All.Contains(unknown) ? unknown : UsbActions.Alert,
            blocking?.ApplyToConnectedDevices ?? monitoring?.ApplyToConnectedDevices ?? true);
    }

    public string Hash => string.Join(";", string.Join(",", AllowedDevices), string.Join(",", BlockedDevices),
        string.Join(",", AllowedClasses.Order()), string.Join(",", BlockedClasses.Order()), UnknownDeviceAction, ApplyToConnectedDevices);
}

public sealed record UsbPolicySnapshot(
    bool MonitorUsbDevices,
    bool BlockUsbDevices,
    bool LegacyBlockUsbStorage,
    UsbSecuritySettings Settings,
    string? ResolvedHash,
    string? MonitorPolicyId,
    string? BlockPolicyId,
    // The policy decisions are attributed to (the block policy when enabled,
    // else the monitor policy -- the same one PolicyId names), with its
    // version and content hash.
    PolicyProvenance? Provenance = null)
{
    public static readonly UsbPolicySnapshot Off = new(false, false, false, UsbSecuritySettings.Default, null, null, null);

    // Monitoring (inventory + events) runs whenever any USB policy applies,
    // independent of enforcement.
    public bool WatchingActive => MonitorUsbDevices || BlockUsbDevices || LegacyBlockUsbStorage;
    public bool EnforcementActive => BlockUsbDevices;

    public string PolicySource => BlockUsbDevices ? UsbPolicyTypes.BlockUsbDevices
        : MonitorUsbDevices ? UsbPolicyTypes.MonitorUsbDevices
        : LegacyBlockUsbStorage ? UsbPolicyTypes.LegacyBlockUsbStorage
        : "none";

    public string? PolicyId => BlockUsbDevices ? BlockPolicyId : MonitorUsbDevices ? MonitorPolicyId : null;

    public static UsbPolicySnapshot FromPolicies(IReadOnlyList<PolicyItem> policies, string? resolvedHash)
    {
        PolicyItem? Enabled(string type) => policies.FirstOrDefault(p => p.Type == type && p.Enabled);
        var monitor = Enabled(UsbPolicyTypes.MonitorUsbDevices);
        var block = Enabled(UsbPolicyTypes.BlockUsbDevices);
        var legacy = Enabled(UsbPolicyTypes.LegacyBlockUsbStorage);
        return new UsbPolicySnapshot(monitor is not null, block is not null, legacy is not null,
            UsbSecuritySettings.From(block?.UsbConfig, monitor?.UsbConfig), resolvedHash, monitor?.Id, block?.Id,
            PolicyProvenance.Of(block ?? monitor, resolvedHash));
    }
}

// ------------------------------------------------------------------------------------------
// Evaluation
// ------------------------------------------------------------------------------------------

public sealed record UsbFunctionDecision(UsbInterface Interface, string Action, string Reason, string? MatchedRule);

public sealed record UsbDecision(string Action, string Reason, string? MatchedRule, IReadOnlyList<UsbFunctionDecision> Functions);

public static class UsbPolicyEvaluator
{
    // Per function (interface; the device itself for single-function
    // devices), first match wins:
    //   1. a block device rule (any identifier)            -> block
    //   2. an allow device rule                            -> allow
    //   3. a blocked class                                 -> block
    //   4. an allowed class                                -> allow
    //   5. legacy block_usb_storage, USBSTOR-backed storage -> block (driver)
    //   6. unknown device (no vendor/product, or no class) -> unknown_device_action
    //   7. default                                         -> allow
    // So: device block rules beat device allow rules; a device allow rule
    // (an approved device) beats class blocks; class blocks beat class
    // allows. The device decision is the most severe function decision.
    // Essential devices can still be *decided* block (and reported); the
    // planner refuses to disable them.
    public static UsbDecision Evaluate(UsbPolicySnapshot snapshot, UsbDevice d)
    {
        var s = snapshot.Settings;
        var block = BestMatch(s.BlockedDevices, d);
        var allow = block is null ? BestMatch(s.AllowedDevices, d) : null;
        var unknownDevice = !d.HasIdentity && !d.IsHub;

        var functions = new List<UsbFunctionDecision>();
        foreach (var f in d.Interfaces)
        {
            UsbFunctionDecision fd =
                block is not null ? new(f, UsbActions.Block, UsbDecisionReasons.BlockedDeviceRule, block)
                : allow is not null ? new(f, UsbActions.Allow, UsbDecisionReasons.AllowedDeviceRule, allow)
                : s.BlockedClasses.Contains(f.Class) ? new(f, UsbActions.Block, UsbDecisionReasons.BlockedClass, "class:" + f.Class)
                : s.AllowedClasses.Contains(f.Class) ? new(f, UsbActions.Allow, UsbDecisionReasons.AllowedClass, "class:" + f.Class)
                : snapshot.LegacyBlockUsbStorage && f.StorageDriver == UsbStorageDrivers.UsbStor
                    ? new(f, UsbActions.Block, UsbDecisionReasons.LegacyUsbStor, UsbPolicyTypes.LegacyBlockUsbStorage)
                : (unknownDevice || f.Class == UsbClasses.Unknown) && !d.IsHub
                    ? new(f, s.UnknownDeviceAction, UsbDecisionReasons.UnknownDevice, null)
                : new(f, UsbActions.Allow, UsbDecisionReasons.DefaultAllow, null);
            functions.Add(fd);
        }
        var worst = functions.OrderByDescending(f => Severity(f.Action)).First();
        return new UsbDecision(worst.Action, worst.Reason, worst.MatchedRule, functions);
    }

    private static int Severity(string action) => action == UsbActions.Block ? 2 : action == UsbActions.Alert ? 1 : 0;

    private static string? BestMatch(IReadOnlyList<string> rules, UsbDevice d) =>
        rules.Where(r => UsbDeviceRule.Matches(r, d)).OrderByDescending(UsbDeviceRule.Specificity).FirstOrDefault();
}

// USB rules as registered with the central evaluator. Pure delegation to
// UsbPolicyEvaluator: decisions are identical to calling it directly.
public sealed class UsbPolicyRuleSet : IPolicyRuleSet<UsbPolicySnapshot, UsbDevice, UsbDecision>
{
    public static readonly UsbPolicyRuleSet Instance = new();

    public string Module => "usb";

    public PolicyProvenance ProvenanceOf(UsbPolicySnapshot snapshot, UsbDecision? detail) =>
        snapshot.Provenance ?? PolicyProvenance.None with { ResolvedHash = snapshot.ResolvedHash };

    public bool Applies(UsbPolicySnapshot snapshot) => snapshot.WatchingActive;

    // block_usb_devices disables devices; monitor_usb_devices (and the legacy
    // driver-wide block, enforced by PolicyWorker) only report here.
    public string EnforcementModeOf(UsbPolicySnapshot snapshot) =>
        snapshot.EnforcementActive ? PolicyEnforcementModes.Enforced : PolicyEnforcementModes.Observational;

    public UsbDecision Evaluate(UsbPolicySnapshot snapshot, UsbDevice subject) => UsbPolicyEvaluator.Evaluate(snapshot, subject);

    public (string Action, string ModuleAction, string Reason, string Explanation, string? MatchedRule) Describe(UsbDecision d) => (
        d.Action switch { UsbActions.Block => PolicyActions.Block, UsbActions.Alert => PolicyActions.Warn, _ => PolicyActions.Allow },
        d.Action,
        d.Reason,
        $"{d.Action} ({d.Reason}{(d.MatchedRule is null ? "" : ": " + d.MatchedRule)}) across {d.Functions.Count} function(s)",
        d.MatchedRule);

    // USB has no fail-open/fail-closed setting. Before the evaluator a rule
    // exception aborted the scan, so nothing was enabled or disabled; that is
    // kept: no decision, the device keeps its current state (fail-static).
    public UsbDecision? OnEvaluationFailure(UsbPolicySnapshot snapshot, UsbDevice subject, Exception error) => null;
}

// ------------------------------------------------------------------------------------------
// Enforcement planning
// ------------------------------------------------------------------------------------------

public static class UsbEnforcementScopes
{
    public const string None = "none";
    public const string Device = "device";         // the whole (single-function) device node
    public const string Interfaces = "interfaces"; // only the matching interface nodes of a composite device
    public const string Partial = "partial";       // some blocked interfaces kept (essential)
    public const string DriverWide = "driver_wide";// legacy: the USBSTOR driver for every device
}

public sealed record UsbEnforcementPlan(
    IReadOnlyList<string> Targets,      // instance ids to disable
    string Scope,
    string? RefusedStatus,              // set when nothing can be disabled
    string Detail);

public static class UsbEnforcementPlanner
{
    // Which device nodes to disable for a block decision, never touching:
    // hubs, HID / input, Bluetooth radios, the system disk, a device whose
    // system-disk status is unknown, or a parent node that also carries an
    // essential interface. A composite device is disabled interface by
    // interface; its parent node only when every interface is blocked and
    // none is essential.
    public static UsbEnforcementPlan Plan(UsbDevice d, UsbDecision decision)
    {
        var blocked = decision.Functions.Where(f => f.Action == UsbActions.Block && f.Reason != UsbDecisionReasons.LegacyUsbStor).ToList();
        if (blocked.Count == 0) return new(Array.Empty<string>(), UsbEnforcementScopes.None, null, "nothing to disable");
        if (d.IsHub) return new(Array.Empty<string>(), UsbEnforcementScopes.None, UsbEnforcementStatuses.ProtectedEssential, "hubs are never disabled (they host unrelated devices)");
        if (d.IsSystemDisk) return new(Array.Empty<string>(), UsbEnforcementScopes.None, UsbEnforcementStatuses.ProtectedEssential, "the device holds the system disk");
        if (d.SystemDiskUnknown) return new(Array.Empty<string>(), UsbEnforcementScopes.None, UsbEnforcementStatuses.Unsupported, "could not confirm the device is not the system disk");

        var allowedTargets = blocked.Where(f => !f.Interface.Essential).ToList();
        var kept = blocked.Count - allowedTargets.Count;
        if (allowedTargets.Count == 0)
            return new(Array.Empty<string>(), UsbEnforcementScopes.None, UsbEnforcementStatuses.ProtectedEssential,
                $"blocked function(s) are essential ({string.Join(", ", blocked.Select(b => b.Interface.Class).Distinct())}); not disabled");

        if (!d.IsComposite)
        {
            if (d.Essential) // e.g. a single-function device with an input child
                return new(Array.Empty<string>(), UsbEnforcementScopes.None, UsbEnforcementStatuses.ProtectedEssential, "the device carries an essential function");
            return new(new[] { d.InstanceId }, UsbEnforcementScopes.Device, null, "device node");
        }

        var allBlockedNoEssential = kept == 0 && blocked.Count == d.Interfaces.Count && !d.Essential;
        if (allBlockedNoEssential)
            return new(new[] { d.InstanceId }, UsbEnforcementScopes.Device, null, $"composite device: all {d.Interfaces.Count} interface(s) blocked");
        var targets = allowedTargets.Select(f => f.Interface.InstanceId).ToList();
        return new(targets, kept > 0 ? UsbEnforcementScopes.Partial : UsbEnforcementScopes.Interfaces, null,
            kept > 0
                ? $"{targets.Count} interface(s) disabled; {kept} essential interface(s) kept"
                : $"{targets.Count} of {d.Interfaces.Count} interface(s) disabled; the rest of the device keeps working");
    }

    // Disabling stops the function driver; it does not switch off port
    // power. Whether a device keeps charging depends on the device and the
    // port (a disabled device may drop to suspend current), so it is never
    // promised.
    public static string ChargingStatus(string enforcement) => enforcement switch
    {
        UsbEnforcementStatuses.DisabledConfirmed or UsbEnforcementStatuses.AlreadyDisabled or UsbEnforcementStatuses.DisableUnconfirmed
            => "data_disabled_port_power_unchanged_charging_not_guaranteed",
        UsbEnforcementStatuses.LegacyDriverDisabled => "storage_driver_disabled_device_powered_charging_not_guaranteed",
        _ => "not_affected",
    };

    public static string MountPrevention(UsbDevice d, string enforcement, bool atArrival) => enforcement switch
    {
        UsbEnforcementStatuses.LegacyDriverDisabled => "pre_enumeration_driver_block",
        UsbEnforcementStatuses.DisabledConfirmed or UsbEnforcementStatuses.AlreadyDisabled or UsbEnforcementStatuses.DisableUnconfirmed
            => d.StorageDriver is null ? "not_storage"
               : atArrival ? "disabled_after_arrival_volume_may_have_mounted_briefly" : "disabled_while_connected_volume_dismounted",
        _ => d.StorageDriver is null ? "not_storage" : "none",
    };
}
