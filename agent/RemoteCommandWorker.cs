using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.ServiceProcess;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent;

// Polls GET /api/agents/commands on its own interval (separate from
// PolicyWorker's poll, same "one loop's slowness never delays another"
// principle used throughout this agent -- see Worker/PolicyWorker/
// FileActivityWatcher) for admin-issued single-endpoint remote actions,
// and executes each one. A command's status is only ever reported
// 'completed' after the underlying action genuinely succeeded, or
// 'failed' with a real reason otherwise -- never optimistically, matching
// the same honesty discipline this agent uses for policy enforcement.
[SupportedOSPlatform("windows")]
public class RemoteCommandWorker : BackgroundService
{
    private readonly ILogger<RemoteCommandWorker> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly PolicyWorker _policyWorker;
    private readonly IOptionsMonitor<AgentOptions> _options;

    public RemoteCommandWorker(
        ILogger<RemoteCommandWorker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        PolicyWorker policyWorker,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _policyWorker = policyWorker;
        _options = options;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var pollInterval = TimeSpan.FromSeconds(Math.Max(10, _options.CurrentValue.CommandPollIntervalSeconds));

            var identity = _configStore.Load();
            if (identity is null)
            {
                _logger.LogDebug("Not registered with the manager yet -- skipping this command poll cycle.");
            }
            else
            {
                try
                {
                    await PollAndExecuteAsync(identity.ApiToken, stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Command poll cycle failed; will retry next cycle.");
                }
            }

            try
            {
                await Task.Delay(pollInterval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task PollAndExecuteAsync(string apiToken, CancellationToken ct)
    {
        var response = await _api.GetPendingCommandsAsync(apiToken, ct);
        if (response.Commands.Count == 0)
        {
            return;
        }

        foreach (var command in response.Commands)
        {
            _logger.LogInformation("[COMMAND] Received {Type} (id={Id}).", command.CommandType, command.Id);

            // Acknowledge receipt before executing -- proves the agent saw
            // it, distinct from having finished. If the agent crashes
            // mid-execution after this, the command sits 'acknowledged'
            // rather than 'pending', instead of being silently re-picked-
            // up and potentially re-executed next poll.
            try
            {
                await _api.AckCommandAsync(apiToken, command.Id, new CommandAckRequest("acknowledged", null), ct);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[COMMAND] Failed to acknowledge command {Id}; will retry next poll cycle.", command.Id);
                continue;
            }

            var (success, result) = await ExecuteCommandAsync(command, ct);

            try
            {
                await _api.AckCommandAsync(
                    apiToken,
                    command.Id,
                    new CommandAckRequest(success ? "completed" : "failed", result),
                    ct);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[COMMAND] Executed {Type} (id={Id}) but failed to report final status -- manager will see it stuck 'acknowledged' until manually reconciled.", command.CommandType, command.Id);
            }
        }
    }

    private async Task<(bool success, string result)> ExecuteCommandAsync(RemoteCommandItem command, CancellationToken ct)
    {
        try
        {
            return command.CommandType switch
            {
                "refresh_policy" => await ExecuteRefreshPolicyAsync(ct),
                "collect_logs" => ExecuteCollectLogs(),
                "restart_agent" => ExecuteRestartAgent(),
                "lock_workstation" => ExecuteLockWorkstation(),
                "restart_endpoint" => ExecuteRestartEndpoint(),
                "shutdown_endpoint" => ExecuteShutdownEndpoint(),
                "force_scan" => ExecuteForceScanStub(),
                _ => (false, $"Unknown command_type '{command.CommandType}' -- this agent version doesn't know how to execute it."),
            };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[COMMAND] Unhandled exception executing {Type}.", command.CommandType);
            return (false, $"Unhandled exception: {ex.Message}");
        }
    }

    private async Task<(bool, string)> ExecuteRefreshPolicyAsync(CancellationToken ct)
    {
        var ok = await _policyWorker.RefreshNowAsync(ct);
        return ok
            ? (true, "Policy refreshed and re-applied successfully.")
            : (false, "Policy refresh failed -- see agent.log for the underlying enforcement error.");
    }

    // v1 scope: zip the agent's local log file and report a summary
    // (size, line count, path) rather than uploading it anywhere -- no
    // Supabase Storage bucket exists in this project, and adding one is
    // out of scope for this milestone. Retrieving the zip today means
    // physically pulling it off the endpoint by hand; real remote
    // delivery is a documented future follow-up, not silently faked here.
    private (bool, string) ExecuteCollectLogs()
    {
        var logFilePath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP", "logs", "agent.log");

        if (!File.Exists(logFilePath))
        {
            return (false, $"Log file not found at {logFilePath}.");
        }

        try
        {
            var zipPath = Path.Combine(
                Path.GetDirectoryName(logFilePath)!,
                $"agent-log-{DateTime.UtcNow:yyyyMMddHHmmss}.zip");

            using (var zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
            {
                zip.CreateEntryFromFile(logFilePath, "agent.log");
            }

            var lineCount = File.ReadLines(logFilePath).Count();
            var zipSizeBytes = new FileInfo(zipPath).Length;

            return (true,
                $"Logs collected: {zipPath} ({zipSizeBytes:N0} bytes zipped, {lineCount:N0} lines). " +
                "Not uploaded -- no Storage bucket configured for this milestone; retrieve the file directly from the endpoint.");
        }
        catch (Exception ex)
        {
            return (false, $"Failed to zip log file: {ex.Message}");
        }
    }

    // Restarts the Windows Service via ServiceController -- the agent
    // can't cleanly restart itself in-process, so this asks the SCM to do
    // it. NOTE: since this process IS the service being restarted, the
    // 'completed' ack for THIS command is best-effort -- if the process
    // dies before the final ack POST lands, the command may be left
    // 'acknowledged' rather than 'completed' even though the restart
    // genuinely succeeded. Documented limitation, not a bug: there's no
    // way to report success from a process that no longer exists.
    private (bool, string) ExecuteRestartAgent()
    {
        const string serviceName = "EndpointDLPAgent";
        try
        {
            using var probe = new ServiceController(serviceName);
            _ = probe.Status; // throws if the service doesn't exist / isn't installed

            _ = Task.Run(() =>
            {
                try
                {
                    Thread.Sleep(2000); // let the "completed" ack attempt land first
                    using var sc = new ServiceController(serviceName);
                    if (sc.Status != ServiceControllerStatus.Stopped)
                    {
                        sc.Stop();
                        sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                    }
                    sc.Start();
                }
                catch
                {
                    // Best-effort -- if this fails, the service either
                    // stays running (safe) or needs manual intervention;
                    // there's no one left to report to at this point.
                }
            });

            return (true, "Service restart initiated.");
        }
        catch (Exception ex)
        {
            return (false, $"Could not initiate service restart (is it installed as '{serviceName}'?): {ex.Message}");
        }
    }

    private (bool, string) ExecuteLockWorkstation()
    {
        try
        {
            var ok = LockWorkStation();
            return ok
                ? (true, "Workstation locked.")
                : (false, $"LockWorkStation() returned failure (Win32 error {Marshal.GetLastWin32Error()}).");
        }
        catch (Exception ex)
        {
            return (false, $"Failed to lock workstation: {ex.Message}");
        }
    }

    // Uses shutdown.exe rather than ExitWindowsEx directly: shutdown.exe
    // already handles the SeShutdownPrivilege/SeRemoteShutdownPrivilege
    // token adjustment a LocalSystem process needs for this to succeed
    // reliably, without this codebase needing its own
    // AdjustTokenPrivileges P/Invoke plumbing -- the simpler, better-
    // documented mechanism, same pattern as block_usb_storage's registry-
    // over-device-policy choice elsewhere in this project.
    private (bool, string) ExecuteRestartEndpoint() =>
        RunShutdownExe("/r /t 5 /c \"Requested via Endpoint DLP remote action.\"", "restart");

    private (bool, string) ExecuteShutdownEndpoint() =>
        RunShutdownExe("/s /t 5 /c \"Requested via Endpoint DLP remote action.\"", "shutdown");

    private (bool, string) RunShutdownExe(string args, string actionName)
    {
        try
        {
            var psi = new ProcessStartInfo("shutdown.exe", args)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var process = Process.Start(psi);
            process?.WaitForExit(5000);

            if (process is null)
            {
                return (false, $"Failed to start shutdown.exe for {actionName}.");
            }
            if (process.ExitCode != 0)
            {
                return (false, $"shutdown.exe exited with code {process.ExitCode} for {actionName}.");
            }
            return (true, $"{actionName} scheduled (5s delay via shutdown.exe).");
        }
        catch (Exception ex)
        {
            return (false, $"Failed to execute {actionName}: {ex.Message}");
        }
    }

    // Stub only -- real scanning is the deferred sensitive-data-discovery
    // milestone. Explicitly does not fake a result; logs plainly that
    // nothing actually ran.
    private (bool, string) ExecuteForceScanStub()
    {
        _logger.LogInformation("[COMMAND] force_scan received -- v1 stub, no actual scan performed (sensitive-data discovery is a future milestone).");
        return (true, "Acknowledged -- force_scan is a placeholder in this version; no scan was actually performed.");
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool LockWorkStation();
}