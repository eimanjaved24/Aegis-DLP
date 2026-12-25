using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.Enforcement;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Platform;

// The shared command loop (acknowledge, verify, execute, report). Only
// refresh_policy, force_scan and engine actions exist on Linux; the rest is
// answered "failed" with the reason, never silently completed.
public sealed class LinuxRemoteCommandWorker : RemoteCommandWorker
{
    public LinuxRemoteCommandWorker(ILogger<RemoteCommandWorker> logger, ManagerApiClient api, ConfigStore configStore, PolicyWorker policyWorker,
        IOptionsMonitor<AgentOptions> options, FileActivityWatcher files, IEnforcementEngine enforcement, IUsbDeviceSource usb,
        IOptions<LinuxAgentOptions> linux, EndpointDlp.Agent.Security.ISecureFileStore store)
        : base(logger, api, configStore, policyWorker, options, files, enforcement, linux.Value.AllowUsbAuthorization ? usb : null)
    {
        var dir = linux.Value.DataDirectory;
        Ledger = new RemoteCommandLedger(Path.Combine(dir, "remote-command-ledger.json"));
        RemoteDisabled = new RemoteDisabledDevices(Path.Combine(dir, "remote-disabled-devices.json"));
        PolicyDisabled = new UsbDisabledDeviceStore(dir, store);
    }

    protected override Task<(bool success, string result)> ExecuteCommandAsync(RemoteCommandItem command, CancellationToken ct) =>
        command.CommandType is "refresh_policy" or "force_scan"
            ? base.ExecuteCommandAsync(command, ct)
            : Task.FromResult((false, $"{command.CommandType} is not supported by the Linux agent."));
}
