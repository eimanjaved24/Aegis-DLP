using System.Runtime.InteropServices;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Platform;

// The one place that says what this agent can do on Linux: the capability
// report shown in the console, and the filter that keeps a policy it cannot
// carry out from being applied or acknowledged.
public sealed class LinuxPlatform : IEndpointPlatform, IPolicyCapabilities
{
    private const string Yes = CapabilityStatuses.Supported, Part = CapabilityStatuses.Partial, No = CapabilityStatuses.Unsupported,
        Off = CapabilityStatuses.NotConfigured, Err = CapabilityStatuses.Error;

    private readonly LinuxAgentOptions _options;
    private readonly LinuxUserSessions? _sessions;
    private readonly BlueZDeviceSource? _bluetooth;
    private readonly string _osName = OsRelease(File.Exists("/etc/os-release") ? File.ReadLines("/etc/os-release") : Array.Empty<string>());
    private readonly string? _kernel = Read("/proc/sys/kernel/osrelease");

    public LinuxPlatform(IOptions<LinuxAgentOptions> options, LinuxUserSessions? sessions = null, BlueZDeviceSource? bluetooth = null)
    {
        _options = options.Value;
        _sessions = sessions;
        _bluetooth = bluetooth;
    }

    private static string? Read(string path)
    {
        try { return File.ReadAllText(path).Trim(); } catch (Exception) { return null; }
    }

    internal static string OsRelease(IEnumerable<string> lines) =>
        lines.FirstOrDefault(l => l.StartsWith("PRETTY_NAME=", StringComparison.Ordinal))?[12..].Trim('"') ?? "Linux";

    public EndpointPlatformReport Report() => new(EndpointPlatforms.Linux, _osName, RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(), _kernel, Capabilities());

    internal IReadOnlyDictionary<string, ModuleCapability> Capabilities()
    {
        var usbBus = Directory.Exists("/sys/bus/usb/devices");
        var sessionError = _sessions?.LastError;
        return new Dictionary<string, ModuleCapability>
        {
            ["file_activity"] = new(Yes, No, "inotify; logged-in users' folders, USB and network mounts, configured folders"),
            ["pii_discovery"] = new(Yes, No, "same detectors as Windows, on monitored folders"),
            ["process_monitoring"] = new(_options.ProcessMonitorLocalLog ? Part : Off, _options.AllowProcessTermination ? Part : Off, "start / exit in the local journal only; owner shown on network events"),
            ["usb"] = new(usbBus ? Yes : Err, _options.AllowUsbAuthorization ? Part : Off, usbBus ? "sysfs and kernel uevents" : "no USB bus in sysfs"),
            ["bluetooth"] = new(_bluetooth?.LastError is null ? Part : Err, No, _bluetooth?.LastError ?? "paired devices from BlueZ; no pairing interception"),
            ["network"] = new(Part, No, "connection polling; no DNS queries, no byte counters"),
            ["user_activity"] = new(sessionError is null ? Part : Err, No, sessionError ?? "logind sessions; no idle time or application usage"),
            ["phishing"] = new(Part, No, "e-mail files in the drop folder; browser addresses are not read"),
            ["browser_upload"] = new(No, No, "not implemented on Linux"),
            ["clipboard"] = new(No, No, "not implemented on Linux"),
            ["print"] = new(No, No, "not implemented on Linux (CUPS)"),
            ["screenshot"] = new(No, No, "not implemented on Linux"),
            ["webcam"] = new(No, No, "not implemented on Linux"),
        };
    }

    public string? WhyUnsupported(PolicyItem p) => p.Type switch
    {
        "pii_discovery" or "monitor_usb_devices" or "monitor_bluetooth_devices" or "monitor_network" or "monitor_user_activity" or "detect_phishing_url" => null,
        "block_usb_devices" => _options.AllowUsbAuthorization ? null : "USB blocking is switched off on this endpoint (Agent:Linux:AllowUsbAuthorization)",
        "block_usb_storage" => "disables a Windows driver; on Linux use block_usb_devices with the mass_storage class",
        "block_bluetooth_devices" => "Bluetooth remediation is not implemented on Linux",
        "block_file_copy" => "file-copy blocking is not implemented on Linux",
        _ => $"{p.Type} is not implemented on Linux",
    };
}

public sealed class UnsupportedUsbStorageEnforcer : IUsbEnforcer
{
    public UsbEnforcementResult Block() => new(false, false, "not supported on Linux");
    public UsbEnforcementResult Unblock() => new(true, false, "nothing to undo on Linux");
    public bool IsCurrentlyBlocked() => false;
}

public sealed class UnsupportedFileCopyEnforcer : IFileCopyEnforcer
{
    public FileCopyEnforcementResult Block(IReadOnlyList<string> extensions) => new(false, false, "not supported on Linux");
    public FileCopyEnforcementResult Unblock() => new(true, false, "nothing to undo on Linux");
    public bool IsCurrentlyBlocked() => false;
}

public sealed class UnsupportedPrintMonitor : IPrintMonitor
{
    public PrintMonitorResult Apply(PrintPolicySnapshot s) => s.MonitorPrinting || s.BlockSensitivePrinting || s.LegacyBlockPrinting
        ? new(false, false, "not supported on Linux") : new(true, false, "print monitoring does not exist on Linux");
    public bool IsWatching => false;
}
