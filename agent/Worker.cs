using System.Net;
using System.Runtime.InteropServices;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent;

public class Worker : BackgroundService
{
    private static readonly string AgentVersion =
        typeof(Worker).Assembly.GetName().Version?.ToString(3) ?? "0.1.0";

    private static readonly TimeSpan InitialBackoff = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(5);

    private readonly ILogger<Worker> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly IOptionsMonitor<AgentOptions> _options;
    private readonly AgentHealthCollector _healthCollector;
    private readonly IEndpointPlatform _platform;

    public Worker(
        ILogger<Worker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        AgentHealthCollector healthCollector,
        IOptionsMonitor<AgentOptions> options,
        IEndpointPlatform? platform = null)
    {
        _platform = platform ?? new WindowsEndpointPlatform();
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _healthCollector = healthCollector;
        _options = options;
    }
    // Tamper-resistance startup check (spec M): distinguishes a sanctioned
// restart_agent-triggered restart from an unauthorized "sc stop" that
// Windows Service Recovery (configured with failureflag 1 -- see
// install.ps1) silently brought back. See RemoteCommandWorker's
// ExecuteRestartAgent for where the marker gets written.
private async Task CheckForUnexpectedRestartAsync(string apiToken, CancellationToken ct)
{
    // Windows Service Recovery only: under systemd a restart is an ordinary,
    // journalled operation of root and says nothing about tampering.
    if (!OperatingSystem.IsWindows()) return;

    var markerPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "EndpointDLP", "expected-restart.marker");

    if (File.Exists(markerPath))
    {
        try { File.Delete(markerPath); } catch { /* best-effort cleanup, not worth failing startup over */ }
        _logger.LogInformation("Startup follows a remote restart_agent command -- expected, no tamper alert.");
        return;
    }

    // A fresh OS boot also looks like "service just started with no
    // marker" -- that's normal (the whole machine restarted, not just
    // this service), not tampering. TickCount64 is milliseconds since
    // the OS itself started; a small value means Windows only just came
    // up, so treat anything under 3 minutes as "this is a boot, not a
    // live restart" -- generous enough to cover a slow-booting VM
    // without false-flagging normal startup as tampering.
    var osUptime = TimeSpan.FromMilliseconds(Environment.TickCount64);
    if (osUptime < TimeSpan.FromMinutes(3))
    {
        _logger.LogInformation("Startup follows an OS boot (uptime {Uptime}) -- normal, no tamper alert.", osUptime);
        return;
    }

    _logger.LogWarning("[TAMPER] Service started with no expected-restart marker, and the OS has been up for {Uptime} -- looks like an unauthorized stop was recovered by Windows Service Recovery. Reporting to manager.", osUptime);

    try
    {
        await _api.ReportTamperAttemptAsync(apiToken, ct);
    }
    catch (Exception ex)
    {
        _logger.LogWarning(ex, "[TAMPER] Failed to report tamper attempt to manager -- will not retry this event (transient, not worth queuing).");
    }
}

// Tamper-resistance stop guard (spec M): BackgroundService.StopAsync
// runs on any stop request, including "sc stop"/"net stop"/Stop-Service.
// Windows Service Recovery (failureflag 1, see install.ps1) only fires
// on a non-zero/crash exit -- a clean StopAsync always reports
// SERVICE_STOPPED with exit 0, which recovery treats as success, not
// failure, so an unauthorized "sc stop" was never being caught. Refuse
// the clean path unless an authorized-stop marker is present (written
// by uninstall.ps1 and by ExecuteRestartAgent's own stop-then-restart
// path); otherwise force a crash-style exit so recovery kicks in and
// CheckForUnexpectedRestartAsync reports the tamper attempt on the
// restart that follows.
private static string AuthorizedStopMarkerPath => Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
    "EndpointDLP", "authorized-stop.marker");

public override async Task StopAsync(CancellationToken cancellationToken)
{
    if (!OperatingSystem.IsWindows())
    {
        await base.StopAsync(cancellationToken); // systemd: SIGTERM is a normal, clean stop
        return;
    }

    if (File.Exists(AuthorizedStopMarkerPath))
    {
        try { File.Delete(AuthorizedStopMarkerPath); } catch { /* best-effort */ }
        _logger.LogInformation("Authorized stop marker present -- shutting down cleanly.");
        await base.StopAsync(cancellationToken);
        return;
    }

    _logger.LogWarning("[TAMPER] Stop requested with no authorized-stop marker -- refusing clean shutdown so Service Recovery restarts us.");
    Environment.Exit(1);
}

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
{
    _logger.LogInformation(
        "Endpoint DLP Agent starting. Manager URL: {ManagerUrl}",
        _options.CurrentValue.ManagerBaseUrl);

    var identity = await EnsureRegisteredAsync(stoppingToken);

    // <-- ADD IT HERE, right after registration succeeds
    await CheckForUnexpectedRestartAsync(identity.ApiToken, stoppingToken);

    var backoff = InitialBackoff;

        while (!stoppingToken.IsCancellationRequested)
        {
            var heartbeatInterval = TimeSpan.FromSeconds(
                Math.Max(5, _options.CurrentValue.HeartbeatIntervalSeconds));

            try
            {
                await _api.HeartbeatAsync(identity.ApiToken, BuildHeartbeatRequest(), stoppingToken);
                _logger.LogInformation("Heartbeat sent successfully.");
                backoff = InitialBackoff;
                await Task.Delay(heartbeatInterval, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized)
            {
                _logger.LogWarning("Manager rejected our API token (401). Re-registering.");
                try
                {
                    identity = await RegisterAsync(stoppingToken);
                    backoff = InitialBackoff;
                }
                catch (Exception regEx)
                {
                    _logger.LogError(regEx, "Re-registration failed. Will retry with backoff.");
                    backoff = await DelayWithBackoff(backoff, stoppingToken);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Heartbeat failed. Retrying with backoff.");
                backoff = await DelayWithBackoff(backoff, stoppingToken);
            }
        }

        _logger.LogInformation("Endpoint DLP Agent stopping.");
    }

    private async Task<AgentIdentity> EnsureRegisteredAsync(CancellationToken ct)
    {
        var existing = _configStore.Load();
        if (existing is not null)
        {
            _logger.LogInformation(
                "Loaded existing agent identity for device {DeviceGuid}.", existing.DeviceGuid);
            return existing;
        }

        _logger.LogInformation("No local config found. Registering with manager for the first time.");
        return await RegisterWithRetryAsync(ct);
    }

    private async Task<AgentIdentity> RegisterWithRetryAsync(CancellationToken ct)
    {
        var backoff = InitialBackoff;

        while (true)
        {
            try
            {
                return await RegisterAsync(ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Registration failed. Retrying in {Seconds}s.", backoff.TotalSeconds);
                backoff = await DelayWithBackoff(backoff, ct);
            }
        }
    }

    private async Task<AgentIdentity> RegisterAsync(CancellationToken ct)
    {
        // Preserve the existing device_guid across re-registration attempts
        // (e.g. a 401 mid-run) instead of minting a new one every time.
        var deviceGuid = _configStore.Load()?.DeviceGuid ?? Guid.NewGuid().ToString();

        var platform = _platform.Report();
        var request = new RegisterRequest(
            Hostname: Environment.MachineName,
            OsVersion: RuntimeInformation.OSDescription,
            AgentVersion: AgentVersion,
            DeviceGuid: deviceGuid,
            LoggedInUser: LoggedInUserResolver.GetActiveConsoleUser(),
            EnrollmentCode: _options.CurrentValue.EnrollmentCode)
        {
            Platform = platform.Platform,
            OsName = platform.OsName,
            Architecture = platform.Architecture,
            KernelVersion = platform.KernelVersion,
            Capabilities = platform.Capabilities,
        };

        var response = await _api.RegisterAsync(request, ct);

        var identity = new AgentIdentity(deviceGuid, response.Token, response.EndpointId);
        _configStore.Save(identity);

        _logger.LogInformation("Registered with manager. Endpoint id: {EndpointId}.", response.EndpointId);
        return identity;
    }

    private HeartbeatRequest BuildHeartbeatRequest()
    {
        var health = _healthCollector.Collect();
        var platform = _platform.Report();
        return new HeartbeatRequest(
            Hostname: Environment.MachineName,
            OsVersion: RuntimeInformation.OSDescription,
            AgentVersion: AgentVersion,
            LoggedInUser: LoggedInUserResolver.GetActiveConsoleUser(),
            CpuUsagePercent: health.CpuUsagePercent,
            RamUsagePercent: health.RamUsagePercent,
            DiskUsagePercent: health.DiskUsagePercent,
            UptimeSeconds: health.UptimeSeconds)
        {
            Platform = platform.Platform,
            OsName = platform.OsName,
            Architecture = platform.Architecture,
            KernelVersion = platform.KernelVersion,
            Capabilities = platform.Capabilities,
        };
    }

    private static async Task<TimeSpan> DelayWithBackoff(TimeSpan backoff, CancellationToken ct)
    {
        try
        {
            await Task.Delay(backoff, ct);
        }
        catch (OperationCanceledException)
        {
            // Expected on shutdown; the caller's loop condition handles exit.
        }

        var next = backoff.TotalSeconds * 2;
        return TimeSpan.FromSeconds(Math.Min(next, MaxBackoff.TotalSeconds));
    }
}
