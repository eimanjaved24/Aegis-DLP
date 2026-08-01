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
// Two enforcement channels today: block_usb_storage (preventive -- see
// IUsbEnforcer/WindowsUsbStorageEnforcer) and block_file_copy (reactive
// detect-and-delete, NOT prevention -- see IFileCopyEnforcer's doc comment
// before assuming otherwise).
public class PolicyWorker : BackgroundService
{
    private readonly ILogger<PolicyWorker> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly PolicyStore _policyStore;
    private readonly IUsbEnforcer _usbEnforcer;
    private readonly IFileCopyEnforcer _fileCopyEnforcer;
    private readonly ClipboardEnforcementState _clipboardEnforcementState;
    private readonly ClipboardMonitoringState _clipboardMonitoringState;
    private readonly IOptionsMonitor<AgentOptions> _options;

    public PolicyWorker(
        ILogger<PolicyWorker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        PolicyStore policyStore,
        IUsbEnforcer usbEnforcer,
        IFileCopyEnforcer fileCopyEnforcer,
        ClipboardEnforcementState clipboardEnforcementState,
        ClipboardMonitoringState clipboardMonitoringState,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _policyStore = policyStore;
        _usbEnforcer = usbEnforcer;
        _fileCopyEnforcer = fileCopyEnforcer;
        _clipboardEnforcementState = clipboardEnforcementState;
        _clipboardMonitoringState = clipboardMonitoringState;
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
                "Reconciling policy enforcement with last cached policy on startup (resolved_hash={Hash}). USB storage blocked={UsbBlocked}, file-copy blocking active={FileCopyBlocking}.",
                cached.ResolvedHash,
                _usbEnforcer.IsCurrentlyBlocked(),
                _fileCopyEnforcer.IsCurrentlyBlocked());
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
    // to enforce (block_usb_storage, block_file_copy) and logs every action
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
        var shouldBlockUsb = usbItem?.Enabled ?? false;

        var usbResult = shouldBlockUsb ? _usbEnforcer.Block() : _usbEnforcer.Unblock();

        if (usbResult.Success)
        {
            _logger.LogInformation(
                "[POLICY] block_usb_storage = {ShouldBlock}. {Detail}",
                shouldBlockUsb,
                usbResult.Detail);
        }
        else
        {
            _logger.LogError(
                "[POLICY] Failed to apply block_usb_storage = {ShouldBlock}: {Detail}",
                shouldBlockUsb,
                usbResult.Detail);
        }

        var fileCopyItem = policy.Policies.Find(p => p.Type == "block_file_copy");
        var shouldBlockFileCopy = fileCopyItem?.Enabled ?? false;
        var hasExtensions = fileCopyItem?.Extensions is { Count: > 0 };

        FileCopyEnforcementResult fileCopyResult;
        if (shouldBlockFileCopy && hasExtensions)
        {
            fileCopyResult = _fileCopyEnforcer.Block(fileCopyItem!.Extensions!);
        }
        else
        {
            fileCopyResult = _fileCopyEnforcer.Unblock();
            if (shouldBlockFileCopy && !hasExtensions)
            {
                // Shouldn't happen -- Express requires extensions whenever
                // type is block_file_copy (migration 0008) -- but if it
                // ever does, fail safe to "not blocking" rather than
                // calling Block() with nothing to match, and say so loudly.
                _logger.LogWarning(
                    "[POLICY] block_file_copy is enabled but has no extensions configured -- treating as unblocked until the policy is fixed in the console.");
            }
        }

        if (fileCopyResult.Success)
        {
            _logger.LogInformation(
                "[POLICY] block_file_copy = {ShouldBlock}. {Detail}",
                shouldBlockFileCopy && hasExtensions,
                fileCopyResult.Detail);
        }
        else
        {
            _logger.LogError(
                "[POLICY] Failed to apply block_file_copy = {ShouldBlock}: {Detail}",
                shouldBlockFileCopy,
                fileCopyResult.Detail);
        }

        // No OS-level action here, so nothing to fail -- this just flips
        // the in-memory flag PasteWatcher's hook reads synchronously on
        // every Ctrl+V (see ClipboardEnforcementState). A sensitive item
        // still has to actually be on the clipboard
        // (ClipboardSensitivityTracker) for anything to be blocked; this
        // only controls whether blocking is *allowed* to happen at all.
        var clipboardItem = policy.Policies.Find(p => p.Type == "block_sensitive_clipboard");
        var shouldBlockClipboard = clipboardItem?.Enabled ?? false;
        _clipboardEnforcementState.BlockEnabled = shouldBlockClipboard;
        _logger.LogInformation("[POLICY] block_sensitive_clipboard = {ShouldBlock}.", shouldBlockClipboard);

        // No OS-level action here either -- flips the flag
        // ClipboardMonitorWorker reads before it will touch NativeClipboard
        // at all. shouldBlockClipboard is OR'd in deliberately, not just
        // monitor_clipboard alone: block_sensitive_clipboard's blocking can
        // only ever fire for an item ClipboardSensitivityTracker already
        // knows is pending, and the monitoring loop below is the only thing
        // that populates it -- so leaving monitoring off while blocking is
        // on would make blocking silently do nothing. See
        // ClipboardMonitoringState's doc comment for the full reasoning.
        var monitorClipboardItem = policy.Policies.Find(p => p.Type == "monitor_clipboard");
        var shouldMonitorClipboard = (monitorClipboardItem?.Enabled ?? false) || shouldBlockClipboard;
        _clipboardMonitoringState.MonitoringEnabled = shouldMonitorClipboard;
        _logger.LogInformation(
            "[POLICY] monitor_clipboard = {ShouldMonitor} (explicit monitor_clipboard={Explicit}, implied by block_sensitive_clipboard={Implied}).",
            shouldMonitorClipboard,
            monitorClipboardItem?.Enabled ?? false,
            shouldBlockClipboard);

        foreach (var item in policy.Policies)
        {
            if (item.Type != "block_usb_storage" && item.Type != "block_file_copy" &&
                item.Type != "block_sensitive_clipboard" && item.Type != "monitor_clipboard")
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

        return usbResult.Success && fileCopyResult.Success;
    }
}
