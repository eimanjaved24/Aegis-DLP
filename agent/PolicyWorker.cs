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
// This is a real enforcement milestone: block_usb_storage actually
// disables USB mass storage via IUsbEnforcer (see
// WindowsUsbStorageEnforcer for the mechanism and its documented
// limitations), and block_sensitive_clipboard actually suppresses a paste
// keystroke via PasteWatcher/ClipboardEnforcementState -- not just a log
// line for either.
public class PolicyWorker : BackgroundService
{
    private readonly ILogger<PolicyWorker> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly PolicyStore _policyStore;
    private readonly IUsbEnforcer _usbEnforcer;
    private readonly ClipboardEnforcementState _clipboardEnforcementState;
    private readonly PhishingWarningState _phishingWarningState;
    private readonly IOptionsMonitor<AgentOptions> _options;

    public PolicyWorker(
        ILogger<PolicyWorker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        PolicyStore policyStore,
        IUsbEnforcer usbEnforcer,
        ClipboardEnforcementState clipboardEnforcementState,
        PhishingWarningState phishingWarningState,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _policyStore = policyStore;
        _usbEnforcer = usbEnforcer;
        _clipboardEnforcementState = clipboardEnforcementState;
        _phishingWarningState = phishingWarningState;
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
            // Covers the reboot/service-restart case: the registry-level
            // USB block is itself persistent across reboot, but we
            // explicitly re-assert here anyway as defense-in-depth against
            // drift (e.g. something else touched the driver state, or the
            // live already-connected-device disable needs re-running for a
            // device that was replugged while the service was stopped).
            _logger.LogInformation(
                "Reconciling USB enforcement with last cached policy on startup (resolved_hash={Hash}). Current driver state: blocked={CurrentlyBlocked}.",
                cached.ResolvedHash,
                _usbEnforcer.IsCurrentlyBlocked());
            ApplyEffectivePolicies(cached);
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
    // re-ack. Otherwise applies real enforcement; only on success does it
    // save the new cache and ack -- a failed enforcement action must never
    // be reported to the manager as applied (sync-status would lie about
    // what's actually in effect on the machine), so on failure this
    // deliberately returns the *old* cached value unchanged, which makes
    // the resolved_hash comparison above keep retrying every subsequent
    // poll cycle until it succeeds.
    private async Task<PolicyResponse?> PollOnceAsync(AgentIdentity identity, PolicyResponse? cached, CancellationToken ct)
    {
        var response = await _api.GetPolicyAsync(identity.ApiToken, ct);

        if (cached is not null && cached.ResolvedHash == response.ResolvedHash)
        {
            return cached;
        }

        _logger.LogInformation("Policy set changed (resolved_hash={Hash}). Applying.", response.ResolvedHash);
        var applied = ApplyEffectivePolicies(response);

        if (!applied)
        {
            _logger.LogError(
                "Enforcement failed for the new policy set (resolved_hash={Hash}) -- NOT saving it as applied and NOT " +
                "acknowledging it to the manager. Sync-status will correctly keep showing this endpoint as not synced " +
                "until enforcement succeeds; will retry next poll cycle.",
                response.ResolvedHash);
            return cached;
        }

        _policyStore.Save(response);

        await _api.AckPolicyAsync(
            identity.ApiToken,
            new PolicyAckRequest(response.Policies.ConvertAll(p => p.Id), response.ResolvedHash),
            ct);

        return response;
    }

    // Applies real enforcement for every policy type this agent knows how
    // to enforce (today: block_usb_storage only) and logs every action
    // taken -- including no-ops ("already in that state") and failures, not
    // just "policy received". Returns false if any enforcement action
    // failed, so the caller can withhold the ack.
    private bool ApplyEffectivePolicies(PolicyResponse policy)
    {
        if (policy.Policies.Count == 0)
        {
            _logger.LogInformation("[POLICY] No policies currently apply to this endpoint.");
        }

        var usbItem = policy.Policies.Find(p => p.Type == "block_usb_storage");
        var shouldBlock = usbItem?.Enabled ?? false;

        var result = shouldBlock ? _usbEnforcer.Block() : _usbEnforcer.Unblock();

        if (result.Success)
        {
            _logger.LogInformation(
                "[POLICY] block_usb_storage = {ShouldBlock}. {Detail}",
                shouldBlock,
                result.Detail);
        }
        else
        {
            _logger.LogError(
                "[POLICY] Failed to apply block_usb_storage = {ShouldBlock}: {Detail}",
                shouldBlock,
                result.Detail);
        }

        // No OS-level action here, so nothing to fail -- this just flips
        // the in-memory flag PasteWatcher's hook reads synchronously on
        // every Ctrl+V (see ClipboardEnforcementState). A sensitive item
        // still has to actually be on the clipboard (ClipboardSensitivityTracker)
        // for anything to be blocked; this only controls whether blocking
        // is *allowed* to happen at all.
        var clipboardItem = policy.Policies.Find(p => p.Type == "block_sensitive_clipboard");
        var shouldBlockClipboard = clipboardItem?.Enabled ?? false;
        _clipboardEnforcementState.BlockEnabled = shouldBlockClipboard;
        _logger.LogInformation("[POLICY] block_sensitive_clipboard = {ShouldBlock}.", shouldBlockClipboard);

        // Same "no OS-level action, just an in-memory switch" shape as
        // block_sensitive_clipboard above -- this only controls whether
        // ScreenIntelligenceWorker is *allowed* to pop a notification for
        // a phishing_email/phishing_url verdict, not whether one is
        // currently showing. See PhishingNotifier for why this is a
        // warning nudge rather than an actual block.
        var phishingWarnItem = policy.Policies.Find(p => p.Type == "warn_on_phishing");
        var shouldWarnPhishing = phishingWarnItem?.Enabled ?? false;
        _phishingWarningState.NotifyEnabled = shouldWarnPhishing;
        _logger.LogInformation("[POLICY] warn_on_phishing = {ShouldWarn}.", shouldWarnPhishing);

        foreach (var item in policy.Policies)
        {
            if (item.Type != "block_usb_storage" && item.Type != "block_sensitive_clipboard" && item.Type != "warn_on_phishing")
            {
                // Future milestones add real enforcement per type; until
                // then, log so an unrecognized type is still visible rather
                // than silently ignored.
                _logger.LogInformation(
                    "[POLICY] {Type} = {Enabled} (no enforcement implemented for this type yet).",
                    item.Type,
                    item.Enabled);
            }
        }

        return result.Success;
    }
}