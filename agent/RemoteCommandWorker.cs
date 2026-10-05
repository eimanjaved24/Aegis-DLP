using System.Diagnostics;
using System.IO.Compression;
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
    // From FileActivityWatcher; internal so tests can substitute one.
    internal OnDemandFileScanner? OnDemandScanner { get; set; }
    private readonly IOptionsMonitor<AgentOptions> _options;

    public RemoteCommandWorker(
        ILogger<RemoteCommandWorker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        PolicyWorker policyWorker,
        IOptionsMonitor<AgentOptions> options,
        // Owner of the on-demand scanner (force_scan). Optional for harnesses
        // that construct this worker without file monitoring.
        FileActivityWatcher? fileActivityWatcher = null)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _policyWorker = policyWorker;
        OnDemandScanner = fileActivityWatcher?.OnDemandScanner;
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

    internal async Task PollAndExecuteAsync(string apiToken, CancellationToken ct)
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

            // force_scan runs in the background and reports its own final
            // status when the scan finishes (see StartForceScan) -- a long
            // sweep must not hold up later commands such as lock_workstation.
            if (command.CommandType == "force_scan" && StartForceScan(apiToken, command, ct))
            {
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
                "lock_workstation" => await ExecuteLockWorkstationAsync(ct),
                "restart_endpoint" => ExecuteRestartEndpoint(),
                "shutdown_endpoint" => ExecuteShutdownEndpoint(),
                "force_scan" => ForceScanNotStarted(),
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

    // Restarts the Windows Service via a detached helper process, NOT by
// calling ServiceController.Stop()+Start() from within this same
// process. Rationale (see README section 10's "Known limitation"):
// this process IS the service being restarted -- if it tries to stop
// itself and then start itself again in the same Task.Run, the Stop()
// call tears the process down before the Start() call can ever run.
// Launching a separate, detached cmd.exe to do the stop+start survives
// the parent's death because the child has no dependency on the
// parent process still existing.
private (bool, string) ExecuteRestartAgent()
{
    const string serviceName = "EndpointDLPAgent";
    try
    {
        using var probe = new ServiceController(serviceName);
        _ = probe.Status; // throws if the service doesn't exist / isn't installed

        // Drop a marker so the next startup can tell this restart apart
        // from an unauthorized "sc stop" that Windows Service Recovery
        // brought back -- see Worker.cs's CheckForUnexpectedRestartAsync.
        // Written here (before the helper stops the service) so it's
        // present by the time the process comes back up.
        var markerPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP", "expected-restart.marker");
        File.WriteAllText(markerPath, DateTime.UtcNow.ToString("o"));

            // Also mark this as an authorized stop, or Worker.StopAsync's new
            // tamper guard will force a crash-exit on the `sc stop` below,
            // misreporting this legitimate restart as tampering.
        var authorizedStopMarkerPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP", "authorized-stop.marker");
            File.WriteAllText(authorizedStopMarkerPath, DateTime.UtcNow.ToString("o"));

        var psi = new ProcessStartInfo("cmd.exe")
        {
            Arguments = $"/c timeout /t 3 /nobreak >nul && sc stop {serviceName} && timeout /t 2 /nobreak >nul && sc start {serviceName}",
            UseShellExecute = true,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden,
        };

        using var helper = Process.Start(psi);
        if (helper is null)
        {
            return (false, "Failed to launch the restart helper process.");
        }

        _logger.LogInformation("[restart_agent] Detached helper process (pid={Pid}) launched to stop and restart the service.", helper.Id);
        return (true, "Restart helper launched; service will stop and restart within ~5 seconds.");
    }
    catch (Exception ex)
    {
        return (false, $"Could not launch restart helper (is the service installed as '{serviceName}'?): {ex.Message}");
    }
}

    // ExecuteLockWorkstation used to call user32.dll!LockWorkStation()
    // directly from this process -- but this process is the LocalSystem
    // service itself, permanently confined to Session 0 by Windows' own
    // service isolation, with no access to any interactive window
    // station. That call was previously confirmed (real installed
    // service, real console session) to always fail with
    // ERROR_ACCESS_DENIED (5) -- correctly reported as a failure, never a
    // false success, but never able to actually lock anything either.
    // See InteractiveSessionLauncher for the real fix: cross into the
    // active interactive session's own desktop for just this one call.
    private async Task<(bool, string)> ExecuteLockWorkstationAsync(CancellationToken ct)
    {
        try
        {
            return await InteractiveSessionLauncher.LockActiveInteractiveSessionAsync(ct);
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

    // force_scan: an on-demand PII discovery scan of the watched locations
    // (OnDemandFileScanner -- policy-gated, bounded, one at a time). Returns
    // true once a run has started; the command's final status is reported
    // by the run itself when it ends. False = not started, and
    // ExecuteCommandAsync reports why (ForceScanNotStarted).
    private bool StartForceScan(string apiToken, RemoteCommandItem command, CancellationToken ct)
    {
        if (OnDemandScanner is null)
        {
            return false;
        }

        return OnDemandScanner.TryStart(async summary =>
        {
            _logger.LogInformation("[COMMAND] force_scan (id={Id}) finished: {Message}", command.Id, summary.Message);
            try
            {
                // Not the stopping token: a run cancelled by shutdown still
                // tries to say so rather than stay 'acknowledged' forever.
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                await _api.AckCommandAsync(
                    apiToken, command.Id, new CommandAckRequest(summary.Ok ? "completed" : "failed", summary.Message), timeout.Token);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[COMMAND] force_scan (id={Id}) finished but its final status could not be reported -- it stays 'acknowledged' on the manager.", command.Id);
            }
        }, ct);
    }

    private (bool, string) ForceScanNotStarted() =>
        OnDemandScanner is null
            ? (false, "On-demand scanning is not available in this agent process.")
            : (false, "An on-demand scan is already running on this endpoint -- this request was not started.");

}