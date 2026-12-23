using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services.Policy;

namespace EndpointDlp.Agent.Services;

// Bluetooth device security: inventory of paired Bluetooth devices (Classic
// and Low Energy), identification, evidence-based classification, policy,
// risk, and post-pairing remediation. This file is the pure part; Windows
// access is in WindowsBluetoothDeviceSource, the lifecycle in
// BluetoothDeviceMonitor.
//
// What Windows lets a service do, and what this module therefore does:
//   * pairing REQUESTS cannot be intercepted system-wide from a service (see
//     BluetoothCapabilities) -- nothing here claims to block before pairing;
//   * pairing-state changes are detected (snapshot diff of the paired set);
//   * a newly paired device is evaluated and, under block_bluetooth_devices,
//     remediated AFTER pairing: its device node disabled (reversible) or its
//     pairing removed (BluetoothRemoveDevice) -- verified before it counts.

public static class BluetoothPolicyTypes
{
    public const string MonitorBluetoothDevices = "monitor_bluetooth_devices";
    public const string BlockBluetoothDevices = "block_bluetooth_devices";
}

public static class BluetoothCapabilities
{
    // Investigated and not implemented, stated in every policy log line and
    // the docs: WinRT DeviceInformationCustomPairing.PairingRequested only
    // fires for pairings this process starts itself; Win32
    // BluetoothRegisterForAuthenticationEx (Classic only) makes the
    // registering process the authentication handler for every pairing on
    // the machine, which from a Session-0 service would take over the user's
    // own pairing UI. Neither can safely observe or reject other pairings.
    public const string PairingRequestMonitoring = "unsupported";
    public const string PairingRequestDetail =
        "Windows does not let a service observe or reject pairing requests made by the user or other apps; pairing is detected after it completes.";
}

public static class BluetoothCategories
{
    public const string Audio = "audio";
    public const string Keyboard = "keyboard";
    public const string Mouse = "mouse";
    public const string Input = "input";               // other HID: gamepads, pens, remotes, BLE HID of unknown kind
    public const string Phone = "phone";
    public const string FileTransfer = "file_transfer"; // OBEX object push / file transfer
    public const string Serial = "serial";             // Serial Port Profile
    public const string Network = "network";           // PAN / dial-up networking
    public const string Computer = "computer";
    public const string Imaging = "imaging";           // printers, scanners, cameras
    public const string Wearable = "wearable";
    public const string Health = "health";
    public const string Peripheral = "peripheral";     // other known peripheral
    public const string Unknown = "unknown";

    public static readonly IReadOnlyList<string> All = new[]
    {
        Audio, Keyboard, Mouse, Input, Phone, FileTransfer, Serial, Network, Computer, Imaging, Wearable, Health, Peripheral, Unknown,
    };

    // Never remediated, whatever the rules: a policy must not take away a
    // user's keyboard or mouse (or another input device such as an
    // accessibility switch).
    public static readonly IReadOnlySet<string> Protected = new HashSet<string> { Keyboard, Mouse, Input };
}

public static class BluetoothEventTypes
{
    public const string Discovered = "discovered";
    public const string Paired = "paired";
    public const string Removed = "removed";
    public const string Connected = "connected";
    public const string Disconnected = "disconnected";
    public const string MetadataUpdated = "metadata_updated";
    public const string PolicyApplied = "policy_applied";
}

public static class BluetoothActions
{
    public const string Allow = "allow";
    public const string Alert = "alert";
    public const string Block = "block";
    public static readonly IReadOnlyList<string> All = new[] { Allow, Alert, Block };
}

public static class BluetoothDecisionReasons
{
    public const string BlockedDeviceRule = "blocked_device_rule";
    public const string AllowedDeviceRule = "allowed_device_rule";
    public const string BlockedCategory = "blocked_category";
    public const string AllowedCategory = "allowed_category";
    public const string UnknownDevice = "unknown_device";
    public const string UnapprovedDevice = "unapproved_device";
    // Declares keyboard / mouse / input but offers file transfer, serial or
    // networking services (BluetoothSpoofCheck).
    public const string SpoofedDevice = "spoofed_device";
    public const string DefaultAllow = "default_allow";
}

public static class BluetoothRemediations
{
    public const string None = "none";
    public const string DisableDevice = "disable_device"; // CM_Disable_DevNode on the device node: reversible
    public const string RemovePairing = "remove_pairing"; // BluetoothRemoveDevice: the device must pair again
}

public static class BluetoothEnforcementStatuses
{
    public const string NotRequested = "not_requested";
    public const string RemediatedConfirmed = "remediated_confirmed";   // verified disabled / no longer paired
    public const string AlreadyRemediated = "already_remediated";
    public const string RemediationUnverified = "remediation_unverified";
    public const string RemediationFailed = "remediation_failed";
    public const string RemediationUnsupported = "remediation_unsupported"; // nothing safe to act on (e.g. no device node / no address)
    public const string ProtectedInput = "protected_input";             // block decided, input device: not remediated
    public const string Backoff = "backoff";                           // repeated failures: not retried yet
    public const string Restored = "restored";                         // previously disabled by the agent, re-enabled
    public const string RestoreFailed = "restore_failed";
}

public static class BluetoothControlDetails
{
    // CM_Disable_DevNode -> CR_NOT_DISABLEABLE (0x28). Windows refuses it for
    // a node with an input device in use under it, e.g. the HID service of a
    // Bluetooth keyboard or mouse: disabling can never stop one.
    public const string NotDisableable = "Windows does not allow this node to be disabled (CR_NOT_DISABLEABLE: an input device in use)";
}

public static class BluetoothTransports
{
    public const string Classic = "classic";
    public const string LowEnergy = "le";
    public const string Unknown = "unknown";
}

public static class BluetoothTriStates
{
    public const string Yes = "yes";
    public const string No = "no";
    public const string Unknown = "unknown";
    public static string Of(bool? v) => v is null ? Unknown : v.Value ? Yes : No;
}

// What the Windows side reports for one paired / remembered device. Fields
// Windows did not provide are null -- never guessed.
public sealed record BluetoothDeviceRecord(
    string? InstanceId,                // device node (BTHENUM\DEV_… / BTHLE\DEV_…); null if only the radio's list has it
    string? Address,                   // 12 upper-case hex digits
    string Transport,
    string? Name,
    uint? ClassOfDevice,               // Classic only
    IReadOnlyList<string> ServiceUuids,// lower-case 128-bit UUIDs from the device's service / GATT nodes
    string? VendorId,                  // Device ID profile / PnP id (4 hex)
    string? VendorIdSource,            // bluetooth_sig | usb_if
    string? ProductId,
    bool? Paired,
    bool? Connected,
    bool IsDisabled,
    IReadOnlyList<string> Sources,     // device_tree | bluetooth_api
    IReadOnlyList<string> Errors,
    // A dual-mode device (most phones, many headsets) has a Classic AND a Low
    // Energy device node with the same address. InstanceId is the Classic one;
    // this holds the other device node and the device's running service nodes
    // (HID, OBEX, audio...), which Windows keeps as siblings of the device
    // node, not children: disabling only the device node leaves a phone's HID
    // mouse working. Remediation disables them all; IsDisabled is true only
    // when every one is.
    IReadOnlyList<string>? CompanionInstanceIds = null)
{
    public IEnumerable<string> AllInstanceIds =>
        (InstanceId is null ? Enumerable.Empty<string>() : new[] { InstanceId }).Concat(CompanionInstanceIds ?? Array.Empty<string>());
}

public sealed record BluetoothSnapshot(IReadOnlyList<BluetoothDeviceRecord> Devices, bool RadioPresent, string? Error = null)
{
    // An enumeration failure is not "every device was removed".
    public bool Usable => Error is null || Devices.Count > 0;
}

public sealed record BluetoothCapability(string Category, string Evidence);

public sealed record BluetoothDevice(
    BluetoothDeviceRecord Record,
    string DeviceKey,
    string IdentityStatus,             // address | instance_only
    string? AddressSuffix,
    IReadOnlyList<string> Categories,
    IReadOnlyList<BluetoothCapability> Capabilities,
    string Manufacturer,
    string MetadataStatus,
    IReadOnlyList<string> MetadataErrors)
{
    // A spoofed input device (BluetoothSpoofCheck) loses the input protection:
    // it exists so a real keyboard is never disabled, not to shield a device
    // that only claims to be one.
    public bool Protected => Categories.Any(BluetoothCategories.Protected.Contains) && Spoof is null;
    // Why the declared class does not match the services, or null.
    public string? Spoof => BluetoothSpoofCheck.Check(Capabilities);
    public bool HasAddress => Record.Address is not null;
    public bool UnknownCategory => Categories.Count == 1 && Categories[0] == BluetoothCategories.Unknown;
    public string Paired => BluetoothTriStates.Of(Record.Paired);
    public string Connected => BluetoothTriStates.Of(Record.Connected);
    public string Fingerprint => string.Join("|", Record.Name, Record.Transport, Record.ClassOfDevice, string.Join(",", Categories),
        string.Join(",", Record.ServiceUuids), Record.VendorId, Record.ProductId, Manufacturer, MetadataStatus);
}

public static partial class BluetoothIdentifiers
{
    [GeneratedRegex(@"^[0-9A-F]{12}$")]
    private static partial Regex Address12();

    // "AA:BB:CC:DD:EE:FF", "aa-bb-…", "AABBCCDDEEFF" -> "AABBCCDDEEFF"; null if
    // not a valid, non-zero address.
    public static string? NormalizeAddress(string? raw)
    {
        if (raw is null) return null;
        var v = raw.Trim().Replace(":", "").Replace("-", "").ToUpperInvariant();
        return Address12().IsMatch(v) && v != "000000000000" ? v : null;
    }

    // Same function as the manager's lib/bluetoothSecurity.js deviceKeyForAddress.
    public static string DeviceKeyForAddress(string address) => "bt-" + Hash("bt-device:" + address.ToUpperInvariant(), 24);
    public static string DeviceKeyForInstance(string instanceId) => "bt-" + Hash("bt-instance:" + instanceId.ToUpperInvariant(), 24);

    public static string AddressSuffix(string address) => $"…:{address[8..10]}:{address[10..12]}";

    private static string Hash(string s, int hexChars) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..hexChars].ToLowerInvariant();

    [GeneratedRegex(@"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])|(?<![0-9A-Fa-f])[0-9A-Fa-f]{12}(?![0-9A-Fa-f])")]
    private static partial Regex EmbeddedAddress();

    // Device-provided names: printable, bounded, and with any embedded
    // Bluetooth address (some devices name themselves "Tracker-A1B2C3D4E5F6")
    // replaced, so an address never leaves the endpoint inside a name.
    public static string? Sanitize(string? raw, int max)
    {
        var v = UsbIdentifiers.Sanitize(raw, max);
        return v is null ? null : EmbeddedAddress().Replace(v, "[address]");
    }
}

public static class BluetoothClassifier
{
    private const string BaseUuidSuffix = "-0000-1000-8000-00805f9b34fb";

    // 16-bit Bluetooth SIG service / GATT UUIDs -> category. Only services
    // whose meaning is unambiguous; others are kept as raw UUIDs.
    private static readonly Dictionary<string, string> Services = new()
    {
        ["1101"] = BluetoothCategories.Serial,        // Serial Port
        ["1103"] = BluetoothCategories.Network,       // Dial-up Networking
        ["1115"] = BluetoothCategories.Network,       // PAN User
        ["1116"] = BluetoothCategories.Network,       // Network Access Point
        ["1117"] = BluetoothCategories.Network,       // Group Ad-hoc Network
        ["1104"] = BluetoothCategories.FileTransfer,  // IrMC Sync
        ["1105"] = BluetoothCategories.FileTransfer,  // OBEX Object Push
        ["1106"] = BluetoothCategories.FileTransfer,  // OBEX File Transfer
        ["1108"] = BluetoothCategories.Audio,         // Headset
        ["1112"] = BluetoothCategories.Audio,         // Headset Audio Gateway
        ["110a"] = BluetoothCategories.Audio,         // A2DP Audio Source
        ["110b"] = BluetoothCategories.Audio,         // A2DP Audio Sink
        ["110d"] = BluetoothCategories.Audio,         // Advanced Audio Distribution
        ["110c"] = BluetoothCategories.Audio,         // AVRCP Target
        ["110e"] = BluetoothCategories.Audio,         // AVRCP
        ["110f"] = BluetoothCategories.Audio,         // AVRCP Controller
        ["111e"] = BluetoothCategories.Audio,         // Hands-Free (the headset side)
        ["111f"] = BluetoothCategories.Phone,         // Hands-Free Audio Gateway (the phone side)
        ["112f"] = BluetoothCategories.Phone,         // Phonebook Access Server
        ["1132"] = BluetoothCategories.Phone,         // Message Access Server
        ["1124"] = BluetoothCategories.Input,         // HID (Classic)
        ["1812"] = BluetoothCategories.Input,         // HID over GATT
        ["180d"] = BluetoothCategories.Health,        // Heart Rate
        ["1808"] = BluetoothCategories.Health,        // Glucose
        ["1810"] = BluetoothCategories.Health,        // Blood Pressure
        ["184e"] = BluetoothCategories.Audio,         // LE Audio: Audio Stream Control
        ["1850"] = BluetoothCategories.Audio,         // LE Audio: Published Audio Capabilities
    };

    public static string? ShortUuid(string uuid) =>
        uuid.Length == 36 && uuid.EndsWith(BaseUuidSuffix, StringComparison.OrdinalIgnoreCase) && uuid.StartsWith("0000", StringComparison.Ordinal)
            ? uuid[4..8].ToLowerInvariant()
            : null;

    // Evidence-based: the Class of Device (Classic), the services Windows
    // installed for the device, and GATT services (LE). A device can be in
    // several categories; no evidence means "unknown" (not trusted).
    public static (IReadOnlyList<string> Categories, IReadOnlyList<BluetoothCapability> Capabilities) Classify(BluetoothDeviceRecord r)
    {
        var caps = new List<BluetoothCapability>();
        if (r.ClassOfDevice is { } cod && cod != 0)
        {
            var major = (cod >> 8) & 0x1F;
            var minor = (cod >> 2) & 0x3F;
            var c = major switch
            {
                1 => BluetoothCategories.Computer,
                2 => BluetoothCategories.Phone,
                3 => BluetoothCategories.Network,
                4 => BluetoothCategories.Audio,
                5 => ((minor >> 4) & 0x3) switch
                {
                    1 => BluetoothCategories.Keyboard,
                    2 => BluetoothCategories.Mouse,
                    3 => BluetoothCategories.Keyboard, // combo keyboard/pointing: Mouse added below
                    _ => (minor & 0xF) is 1 or 2 or 3 or 5 or 7 ? BluetoothCategories.Input : BluetoothCategories.Peripheral,
                },
                6 => BluetoothCategories.Imaging,
                7 => BluetoothCategories.Wearable,
                8 => BluetoothCategories.Peripheral,
                9 => BluetoothCategories.Health,
                _ => null,
            };
            if (c is not null) caps.Add(new(c, "class_of_device"));
            if (major == 5 && ((minor >> 4) & 0x3) == 3) caps.Add(new(BluetoothCategories.Mouse, "class_of_device"));
            if ((cod & (1u << 20)) != 0) caps.Add(new(BluetoothCategories.FileTransfer, "class_of_device:object_transfer"));
            if ((cod & (1u << 22)) != 0) caps.Add(new(BluetoothCategories.Phone, "class_of_device:telephony"));
            if ((cod & (1u << 17)) != 0) caps.Add(new(BluetoothCategories.Network, "class_of_device:networking"));
        }
        foreach (var uuid in r.ServiceUuids)
        {
            var s = ShortUuid(uuid);
            if (s is not null && Services.TryGetValue(s, out var c))
                caps.Add(new(c, (r.Transport == BluetoothTransports.LowEnergy ? "gatt:" : "service:") + s));
        }
        // A generic "input" next to a precise keyboard / mouse is redundant.
        if (caps.Any(c => c.Category is BluetoothCategories.Keyboard or BluetoothCategories.Mouse))
            caps.RemoveAll(c => c.Category == BluetoothCategories.Input);
        caps = caps.DistinctBy(c => (c.Category, c.Evidence)).ToList();
        var cats = caps.Select(c => c.Category).Distinct().OrderBy(c => c, StringComparer.Ordinal).ToList();
        return (cats.Count == 0 ? new[] { BluetoothCategories.Unknown } : cats, caps);
    }

    public static BluetoothDevice Build(BluetoothDeviceRecord r)
    {
        r = r with { Name = BluetoothIdentifiers.Sanitize(r.Name, 128) };
        var (cats, caps) = Classify(r);
        var errors = r.Errors.ToList();
        var key = r.Address is not null ? BluetoothIdentifiers.DeviceKeyForAddress(r.Address)
            : r.InstanceId is not null ? BluetoothIdentifiers.DeviceKeyForInstance(r.InstanceId)
            : "bt-" + new string('0', 24);
        if (r.Address is null) errors.Add("Bluetooth address not exposed");
        if (cats[0] == BluetoothCategories.Unknown) errors.Add("no class of device or known service to classify by");
        // A manufacturer only from a Device ID vendor id -- never from the name.
        var manufacturer = r.VendorId is null ? "unknown" : $"{(r.VendorIdSource == "usb_if" ? "USB-IF" : "Bluetooth SIG")} vendor {r.VendorId}";
        var status = r.Address is null && cats[0] == BluetoothCategories.Unknown ? "unavailable" : errors.Count > 0 ? "partial" : "complete";
        return new BluetoothDevice(r, key, r.Address is not null ? "address" : "instance_only",
            r.Address is null ? null : BluetoothIdentifiers.AddressSuffix(r.Address), cats, caps, manufacturer, status, errors.Take(8).ToList());
    }
}

// FYP-1 Module 5: "validates that the declared device class matches the actual
// service profile, flagging spoofed devices". Deterministic (no model): a
// device that declares an input class -- keyboard, mouse or other HID, from
// its Class of Device or a HID service -- must not also offer a channel that
// can move data out: OBEX file transfer, Serial Port, or PAN / dial-up
// networking (from its installed services, GATT services or the Class of
// Device service bits). Real keyboards and mice do not; a "keyboard" that
// does is the attack the proposal describes (e.g. a HID that also exposes
// SPP or OBEX). Audio and other classes are not checked: phones and car kits
// legitimately combine audio with file transfer.
public static class BluetoothSpoofCheck
{
    private static readonly IReadOnlySet<string> DataChannels = new HashSet<string>
        { BluetoothCategories.FileTransfer, BluetoothCategories.Serial, BluetoothCategories.Network };

    public static string? Check(IReadOnlyList<BluetoothCapability> caps)
    {
        var declared = caps.Where(c => BluetoothCategories.Protected.Contains(c.Category)).ToList();
        if (declared.Count == 0) return null;
        var channels = caps.Where(c => DataChannels.Contains(c.Category)).ToList();
        if (channels.Count == 0) return null;
        var claim = declared.Select(c => c.Category).Distinct().OrderBy(c => c, StringComparer.Ordinal);
        var offers = channels.Select(c => $"{c.Category} ({c.Evidence})").Distinct().OrderBy(c => c, StringComparer.Ordinal);
        var text = $"declares {string.Join("/", claim)} but offers {string.Join(", ", offers)}";
        return text.Length <= 150 ? text : text[..149] + "…";
    }
}

// ------------------------------------------------------------------------------------------
// Rules and settings
// ------------------------------------------------------------------------------------------

public static partial class BluetoothDeviceRule
{
    [GeneratedRegex(@"^(?:bt-(?<key>[0-9a-f]{24})|vendor:(?<src>sig|usb):(?<vid>[0-9a-f]{4})(?::(?<pid>[0-9a-f]{4}))?)$")]
    private static partial Regex RuleRegex();

    public static string? Normalize(string? raw)
    {
        var v = raw?.Trim().ToLowerInvariant();
        return v is not null && RuleRegex().IsMatch(v) ? v : null;
    }

    // Missing identifiers never match: a device key rule needs the device's
    // key, a vendor rule a Device ID vendor id from the same source.
    public static bool Matches(string rule, BluetoothDevice d)
    {
        var m = RuleRegex().Match(rule);
        if (!m.Success) return false;
        if (m.Groups["key"].Success) return d.DeviceKey == "bt-" + m.Groups["key"].Value;
        var src = m.Groups["src"].Value == "usb" ? "usb_if" : "bluetooth_sig";
        if (d.Record.VendorId is null || d.Record.VendorIdSource != src || d.Record.VendorId != m.Groups["vid"].Value) return false;
        return !m.Groups["pid"].Success || d.Record.ProductId == m.Groups["pid"].Value;
    }

    public static int Specificity(string rule) => rule.StartsWith("bt-") ? 3 : rule.Count(ch => ch == ':') == 3 ? 2 : 1;
}

public sealed record BluetoothSecuritySettings(
    IReadOnlyList<string> AllowedDevices,
    IReadOnlyList<string> BlockedDevices,
    IReadOnlySet<string> AllowedCategories,
    IReadOnlySet<string> BlockedCategories,
    string UnknownDeviceAction,
    bool RequireApproval,
    string UnapprovedDeviceAction,
    string Remediation,
    int AlertMinRisk,
    bool ApplyToPairedDevices,
    string SpoofedDeviceAction = BluetoothActions.Block)
{
    public const int MaxRules = 500;
    public static readonly BluetoothSecuritySettings Default = From(null, null);

    // Keys from the blocking policy's config win, then the monitoring one's.
    public static BluetoothSecuritySettings From(BluetoothConfig? blocking, BluetoothConfig? monitoring)
    {
        T? Pick<T>(Func<BluetoothConfig, T?> get) where T : class => (blocking is null ? null : get(blocking)) ?? (monitoring is null ? null : get(monitoring));
        T? PickV<T>(Func<BluetoothConfig, T?> get) where T : struct => (blocking is null ? null : get(blocking)) ?? (monitoring is null ? null : get(monitoring));
        IReadOnlyList<string> Rules(Func<BluetoothConfig, List<string>?> get) =>
            (Pick(get) ?? new List<string>()).Select(BluetoothDeviceRule.Normalize).OfType<string>().Distinct().Take(MaxRules).ToList();
        IReadOnlySet<string> Cats(Func<BluetoothConfig, List<string>?> get, bool blockable) =>
            (Pick(get) ?? new List<string>()).Select(c => c?.Trim().ToLowerInvariant())
                .Where(c => c is not null && BluetoothCategories.All.Contains(c) && (!blockable || !BluetoothCategories.Protected.Contains(c)))
                .Select(c => c!).ToHashSet();
        string Action(string? v, string fallback, bool allowAllow = true) =>
            v is not null && BluetoothActions.All.Contains(v) && (allowAllow || v != BluetoothActions.Allow) ? v : fallback;
        var remediation = Pick(c => c.Remediation);
        var risk = PickV(c => c.AlertMinRisk);
        return new BluetoothSecuritySettings(
            Rules(c => c.AllowedDevices),
            Rules(c => c.BlockedDevices),
            Cats(c => c.AllowedCategories, blockable: false),
            Cats(c => c.BlockedCategories, blockable: true),
            Action(Pick(c => c.UnknownDeviceAction), BluetoothActions.Alert),
            PickV(c => c.RequireApproval) ?? false,
            Action(Pick(c => c.UnapprovedDeviceAction), BluetoothActions.Alert, allowAllow: false),
            remediation is BluetoothRemediations.DisableDevice or BluetoothRemediations.RemovePairing ? remediation : BluetoothRemediations.DisableDevice,
            risk is >= 0 and <= 100 ? risk.Value : 50,
            PickV(c => c.ApplyToPairedDevices) ?? true,
            Action(Pick(c => c.SpoofedDeviceAction), BluetoothActions.Block, allowAllow: false));
    }
}

public sealed record BluetoothPolicySnapshot(
    bool MonitorBluetoothDevices,
    bool BlockBluetoothDevices,
    BluetoothSecuritySettings Settings,
    string? ResolvedHash,
    string? MonitorPolicyId,
    string? BlockPolicyId,
    // The policy decisions are attributed to (same one PolicyId names).
    PolicyProvenance? Provenance = null)
{
    public static readonly BluetoothPolicySnapshot Off = new(false, false, BluetoothSecuritySettings.Default, null, null, null);

    public bool WatchingActive => MonitorBluetoothDevices || BlockBluetoothDevices;
    public bool EnforcementActive => BlockBluetoothDevices;
    public string PolicySource => BlockBluetoothDevices ? BluetoothPolicyTypes.BlockBluetoothDevices
        : MonitorBluetoothDevices ? BluetoothPolicyTypes.MonitorBluetoothDevices : "none";
    public string? PolicyId => BlockBluetoothDevices ? BlockPolicyId : MonitorBluetoothDevices ? MonitorPolicyId : null;

    public static BluetoothPolicySnapshot FromPolicies(IReadOnlyList<PolicyItem> policies, string? resolvedHash)
    {
        PolicyItem? Enabled(string type) => policies.FirstOrDefault(p => p.Type == type && p.Enabled);
        var monitor = Enabled(BluetoothPolicyTypes.MonitorBluetoothDevices);
        var block = Enabled(BluetoothPolicyTypes.BlockBluetoothDevices);
        return new BluetoothPolicySnapshot(monitor is not null, block is not null,
            BluetoothSecuritySettings.From(block?.BluetoothConfig, monitor?.BluetoothConfig), resolvedHash, monitor?.Id, block?.Id,
            PolicyProvenance.Of(block ?? monitor, resolvedHash));
    }
}

// ------------------------------------------------------------------------------------------
// Evaluation and risk
// ------------------------------------------------------------------------------------------

public sealed record BluetoothDecision(string Action, string Reason, string? MatchedRule);

// Bluetooth rules as registered with the central evaluator; pure delegation
// to BluetoothPolicyEvaluator.
public sealed class BluetoothPolicyRuleSet : IPolicyRuleSet<BluetoothPolicySnapshot, BluetoothDevice, BluetoothDecision>
{
    public static readonly BluetoothPolicyRuleSet Instance = new();
    public string Module => "bluetooth";
    public PolicyProvenance ProvenanceOf(BluetoothPolicySnapshot s, BluetoothDecision? d) => s.Provenance ?? PolicyProvenance.None with { ResolvedHash = s.ResolvedHash };
    public bool Applies(BluetoothPolicySnapshot s) => s.WatchingActive;
    // block_bluetooth_devices remediates after pairing; monitor only reports.
    public string EnforcementModeOf(BluetoothPolicySnapshot s) => s.EnforcementActive ? PolicyEnforcementModes.Enforced : PolicyEnforcementModes.Observational;
    public BluetoothDecision Evaluate(BluetoothPolicySnapshot s, BluetoothDevice d) => BluetoothPolicyEvaluator.Evaluate(s, d);
    public (string Action, string ModuleAction, string Reason, string Explanation, string? MatchedRule) Describe(BluetoothDecision d) => (
        d.Action switch { BluetoothActions.Block => PolicyActions.Block, BluetoothActions.Alert => PolicyActions.Warn, _ => PolicyActions.Allow },
        d.Action, d.Reason, $"{d.Action} ({d.Reason}{(d.MatchedRule is null ? "" : ": " + d.MatchedRule)})", d.MatchedRule);
    // No fail-open/fail-closed setting; a rule exception used to abort the
    // scan. Kept: no new decision, the device keeps its state (fail-static).
    public BluetoothDecision? OnEvaluationFailure(BluetoothPolicySnapshot s, BluetoothDevice d, Exception e) => null;
}

public static class BluetoothPolicyEvaluator
{
    // First match wins:
    //   1. a block device rule                         -> block
    //   2. an allow device rule                        -> allow
    //   2a. declared class does not match its services -> spoofed_device_action
    //   3. any of the device's categories is blocked   -> block
    //   4. any of its categories is allowed            -> allow
    //   5. unknown device (no address, or no category) -> unknown_device_action
    //   6. require_approval and not allowed above      -> unapproved_device_action
    //   7. default                                     -> allow
    // Block device rules beat allow device rules; an allowed device is exempt
    // from category blocks; category blocks beat category allows. Protected
    // (input) devices can still be decided "block" -- remediation refuses.
    public static BluetoothDecision Evaluate(BluetoothPolicySnapshot snapshot, BluetoothDevice d)
    {
        var s = snapshot.Settings;
        if (Best(s.BlockedDevices, d) is { } b) return new(BluetoothActions.Block, BluetoothDecisionReasons.BlockedDeviceRule, b);
        if (Best(s.AllowedDevices, d) is { } a) return new(BluetoothActions.Allow, BluetoothDecisionReasons.AllowedDeviceRule, a);
        // before category allows: "keyboard" is often an allowed category, and that is what a spoofed device claims
        if (d.Spoof is not null) return new(s.SpoofedDeviceAction, BluetoothDecisionReasons.SpoofedDevice, null);
        if (d.Categories.FirstOrDefault(s.BlockedCategories.Contains) is { } bc) return new(BluetoothActions.Block, BluetoothDecisionReasons.BlockedCategory, "category:" + bc);
        if (d.Categories.FirstOrDefault(s.AllowedCategories.Contains) is { } ac) return new(BluetoothActions.Allow, BluetoothDecisionReasons.AllowedCategory, "category:" + ac);
        if (!d.HasAddress || d.UnknownCategory) return new(s.UnknownDeviceAction, BluetoothDecisionReasons.UnknownDevice, null);
        if (s.RequireApproval) return new(s.UnapprovedDeviceAction, BluetoothDecisionReasons.UnapprovedDevice, null);
        return new(BluetoothActions.Allow, BluetoothDecisionReasons.DefaultAllow, null);
    }

    private static string? Best(IReadOnlyList<string> rules, BluetoothDevice d) =>
        rules.Where(r => BluetoothDeviceRule.Matches(r, d)).OrderByDescending(BluetoothDeviceRule.Specificity).FirstOrDefault();
}

public sealed record BluetoothRiskFactor(string Code, int Points, string Description);
public sealed record BluetoothRisk(int Score, string Band, IReadOnlyList<BluetoothRiskFactor> Factors);

public static class BluetoothRiskScorer
{
    public const int AllowedDeviceCap = 15;

    // A policy / exposure heuristic, 0-100 -- not a probability of
    // compromise. Each piece of evidence counts once; the score is the sum of
    // the factor points (a cap for an explicitly allowed device is itself a
    // negative factor, so the factors always add up to the score). Bands:
    // low < 25, medium < 50, high < 75, critical >= 75.
    public static BluetoothRisk Score(BluetoothDevice d, BluetoothDecision decision, BluetoothPolicySnapshot snapshot, string enforcement, int priorViolations)
    {
        var f = new List<BluetoothRiskFactor>();
        switch (decision.Reason)
        {
            case BluetoothDecisionReasons.BlockedDeviceRule:
                f.Add(new("rule:blocked_device", 60, $"matches block rule {decision.MatchedRule}"));
                break;
            case BluetoothDecisionReasons.BlockedCategory:
                f.Add(new("rule:blocked_category", 45, $"device category {decision.MatchedRule?.Replace("category:", "")} is blocked"));
                break;
            case BluetoothDecisionReasons.SpoofedDevice:
                f.Add(new("identity:class_mismatch", 50, d.Spoof ?? "declared class does not match its services"));
                break;
            case BluetoothDecisionReasons.UnapprovedDevice:
                f.Add(new("policy:unapproved", 30, "not on the approved device list"));
                if (d.Protected) f.Add(new("policy:unapproved_input", 10, "unapproved input device (keyboard / mouse / HID)"));
                break;
        }
        if (!d.HasAddress) f.Add(new("identity:no_address", 15, "Bluetooth address not available"));
        if (d.UnknownCategory) f.Add(new("identity:unknown_category", 10, "no class of device or known service"));
        var fileTransferBlocked = decision.Reason == BluetoothDecisionReasons.BlockedCategory && decision.MatchedRule == "category:" + BluetoothCategories.FileTransfer;
        if (d.Categories.Contains(BluetoothCategories.FileTransfer) && !fileTransferBlocked)
            f.Add(new("capability:file_transfer", 10, "can send or receive files (OBEX)"));
        if (d.Categories.Contains(BluetoothCategories.Network) || d.Categories.Contains(BluetoothCategories.Serial))
            f.Add(new("capability:network_or_serial", 5, "offers a network or serial connection"));
        if (enforcement is BluetoothEnforcementStatuses.RemediationFailed or BluetoothEnforcementStatuses.RemediationUnverified
            or BluetoothEnforcementStatuses.RemediationUnsupported or BluetoothEnforcementStatuses.Backoff)
            f.Add(new("enforcement:not_remediated", 15, "a block was decided but the device could not be (verifiably) remediated"));
        if (priorViolations > 0)
            f.Add(new("history:repeated", Math.Min(15, 5 * priorViolations), $"{priorViolations} earlier block decision(s) for this device"));

        var sum = f.Sum(x => x.Points);
        if (decision.Reason == BluetoothDecisionReasons.AllowedDeviceRule && sum > AllowedDeviceCap)
            f.Add(new("rule:allowed_device_cap", AllowedDeviceCap - sum, $"explicitly allowed device: risk capped at {AllowedDeviceCap}"));
        sum = f.Sum(x => x.Points);
        if (sum > 100) f.Add(new("score:clamp", 100 - sum, "score clamped to 100"));
        var score = Math.Clamp(f.Sum(x => x.Points), 0, 100);
        return new BluetoothRisk(score, BandOf(score), f);
    }

    public static string BandOf(int score) => score >= 75 ? "critical" : score >= 50 ? "high" : score >= 25 ? "medium" : "low";

    // Alerts follow the policy: a block decision, a remediation problem, an
    // alert action, or risk at/above alert_min_risk.
    public static bool ShouldAlert(BluetoothDecision decision, string enforcement, BluetoothRisk risk, BluetoothPolicySnapshot snapshot) =>
        decision.Action is BluetoothActions.Block or BluetoothActions.Alert
        || enforcement is BluetoothEnforcementStatuses.RemediationFailed or BluetoothEnforcementStatuses.RemediationUnverified
            or BluetoothEnforcementStatuses.RemediationUnsupported or BluetoothEnforcementStatuses.RestoreFailed
        || risk.Score >= snapshot.Settings.AlertMinRisk;
}
