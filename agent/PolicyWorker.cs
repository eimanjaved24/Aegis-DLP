using System.Net;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent;

// Polls GET /api/agents/policy on its own interval, separate from Worker's
// heartbeat loop, so a slow/failing policy fetch never delays heartbeats
// and vice versa. Reads the current API token from ConfigStore on every
// cycle (rather than holding its own copy) so it automatically picks up a
// fresh token after Worker re-registers post-401, instead of needing to
// coordinate directly with that loop.
//
// This is a *pipeline* milestone: "applying" block_usb_storage means
// logging what would happen, not actually blocking a device.
public class PolicyWorker : BackgroundService
{
    private readonly ILogger<PolicyWorker> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly PolicyStore _policyStore;
    private readonly IOptionsMonitor<AgentOptions> _options;

    public PolicyWorker(
        ILogger<PolicyWorker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        PolicyStore policyStore,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _policyStore = policyStore;
        _options = options;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var cached = _policyStore.Load();
        if (cached is null)
        {
            _logger.LogInformation(
                "No cached policy yet. Safe baseline in effect (no restrictions) until the first successful policy fetch.");
        }
        else
        {
            _logger.LogInformation("Loaded cached policy from last successful sync. Re-asserting it now.");
            LogEffectivePolicies(cached);
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            var pollInterval = TimeSpan.FromSeconds(
                Math.Max(5, _options.CurrentValue.PolicyPollIntervalSeconds));

            var identity = _configStore.Load();
            if (identity is null)
            {
                _logger.LogDebug("Not registered with the manager yet -- skipping this policy poll cycle.");
            }
            else
            {
                try
                {
                    cached = await PollOnceAsync(identity, cached, stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized)
                {
                    _logger.LogWarning(
                        "Manager rejected our API token (401) fetching policy -- waiting for the heartbeat loop to re-register. " +
                        "Still enforcing last cached policy (resolved_hash={Hash}).",
                        cached?.ResolvedHash ?? "none");
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(
                        ex,
                        "Policy fetch/ack failed. Still enforcing last cached policy (resolved_hash={Hash}). Retrying in {Seconds}s.",
                        cached?.ResolvedHash ?? "none",
                        pollInterval.TotalSeconds);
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

        _logger.LogInformation("Policy polling loop stopping.");
    }

    // Fetches the current resolved policy set. If it's unchanged from what's
    // already cached (same resolved_hash), there's nothing to re-apply or
    // re-ack. Otherwise saves the new set locally, logs the effective
    // enforcement state, and acks it so the console's sync-status view
    // reflects that this endpoint is up to date.
    private async Task<PolicyResponse> PollOnceAsync(AgentIdentity identity, PolicyResponse? cached, CancellationToken ct)
    {
        var response = await _api.GetPolicyAsync(identity.ApiToken, ct);

        if (cached is not null && cached.ResolvedHash == response.ResolvedHash)
        {
            return cached;
        }

        _policyStore.Save(response);
        _logger.LogInformation("Policy set changed (resolved_hash={Hash}). Applying.", response.ResolvedHash);
        LogEffectivePolicies(response);

        await _api.AckPolicyAsync(
            identity.ApiToken,
            new PolicyAckRequest(response.Policies.ConvertAll(p => p.Id), response.ResolvedHash),
            ct);

        return response;
    }

    private void LogEffectivePolicies(PolicyResponse policy)
    {
        if (policy.Policies.Count == 0)
        {
            _logger.LogInformation("[POLICY] No policies currently apply to this endpoint.");
            return;
        }

        foreach (var item in policy.Policies)
        {
            if (item.Type == "block_usb_storage")
            {
                _logger.LogInformation(
                    "[POLICY] block_usb_storage = {Enabled} -- USB storage would now be {State}.",
                    item.Enabled,
                    item.Enabled ? "blocked" : "allowed");
            }
            else
            {
                // Future milestones add real enforcement per type; until
                // then, log so an unrecognized type is still visible.
                _logger.LogInformation(
                    "[POLICY] {Type} = {Enabled} (no enforcement implemented for this type yet).",
                    item.Type,
                    item.Enabled);
            }
        }
    }
}
