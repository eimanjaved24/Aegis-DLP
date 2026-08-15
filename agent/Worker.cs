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

    public Worker(
        ILogger<Worker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        AgentHealthCollector healthCollector,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _healthCollector = healthCollector;
        _options = options;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "Endpoint DLP Agent starting. Manager URL: {ManagerUrl}",
            _options.CurrentValue.ManagerBaseUrl);

        var identity = await EnsureRegisteredAsync(stoppingToken);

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

        var request = new RegisterRequest(
            Hostname: Environment.MachineName,
            OsVersion: RuntimeInformation.OSDescription,
            AgentVersion: AgentVersion,
            DeviceGuid: deviceGuid,
            LoggedInUser: LoggedInUserResolver.GetActiveConsoleUser(),
            EnrollmentCode: _options.CurrentValue.EnrollmentCode);

        var response = await _api.RegisterAsync(request, ct);

        var identity = new AgentIdentity(deviceGuid, response.Token, response.EndpointId);
        _configStore.Save(identity);

        _logger.LogInformation("Registered with manager. Endpoint id: {EndpointId}.", response.EndpointId);
        return identity;
    }

    private HeartbeatRequest BuildHeartbeatRequest()
    {
        var health = _healthCollector.Collect();
        return new HeartbeatRequest(
            Hostname: Environment.MachineName,
            OsVersion: RuntimeInformation.OSDescription,
            AgentVersion: AgentVersion,
            LoggedInUser: LoggedInUserResolver.GetActiveConsoleUser(),
            CpuUsagePercent: health.CpuUsagePercent,
            RamUsagePercent: health.RamUsagePercent,
            DiskUsagePercent: health.DiskUsagePercent,
            UptimeSeconds: health.UptimeSeconds); 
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
