using System.Net;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using EndpointDlp.Agent.Services.EmailDlp;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent;

// Polls GET /api/agents/policy on its own interval, separate from Worker's
// heartbeat loop, so a slow/failing policy fetch never delays heartbeats
// and vice versa. Reads the current API token from ConfigStore on every
// cycle (rather than holding its own copy) so it automatically picks up a
// fresh token after Worker re-registers post-401, instead of needing to
// coordinate directly with that loop.
//
// Three enforcement channels today: block_usb_storage (preventive -- see
// IUsbEnforcer/WindowsUsbStorageEnforcer) and block_file_copy (reactive
// detect-and-delete, NOT prevention -- see IFileCopyEnforcer's doc comment
// before assuming otherwise), and print security (monitor_printing /
// block_sensitive_printing / legacy block_printing: per-job pause+delete of
// spooled jobs, also NOT guaranteed prevention -- see PrintJobMonitor).
public class PolicyWorker : BackgroundService
{
    private readonly ILogger<PolicyWorker> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly PolicyStore _policyStore;
    private readonly IUsbEnforcer _usbEnforcer;
    private readonly IFileCopyEnforcer _fileCopyEnforcer;
    private readonly IPrintMonitor _printMonitor;
    private readonly IUsbDeviceMonitor _usbDeviceMonitor;
    private readonly IBluetoothDeviceMonitor _bluetoothMonitor;
    private readonly PhishingDetectionState _phishingDetectionState;
    private readonly ClipboardPolicyState _clipboardPolicyState;
    private readonly ScreenTextPolicyState _screenTextPolicyState;
    private readonly ScreenshotPolicyState? _screenshotPolicyState;
    private readonly UserActivityPolicyState? _userActivityPolicyState;
    private readonly BrowserSensingPolicyState? _browserSensingState;
    private readonly WebcamPolicyState? _webcamPolicyState;
    private readonly EmailDlpPolicyState? _emailDlpPolicyState;
    private readonly IOptionsMonitor<AgentOptions> _options;
    private readonly IPolicyCapabilities? _capabilities;
    // With a capability filter, the first poll after a start always
    // re-applies: an upgrade can add support without the hash changing.
    private bool _reapplyOnce;

    public PolicyWorker(
        ILogger<PolicyWorker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        PolicyStore policyStore,
        IUsbEnforcer usbEnforcer,
        IFileCopyEnforcer fileCopyEnforcer,
        IPrintMonitor printMonitor,
        IUsbDeviceMonitor usbDeviceMonitor,
        IBluetoothDeviceMonitor bluetoothMonitor,
        PhishingDetectionState phishingDetectionState,
        ClipboardPolicyState clipboardPolicyState,
        ScreenTextPolicyState screenTextPolicyState,
        IOptionsMonitor<AgentOptions> options,
        ScreenshotPolicyState? screenshotPolicyState = null,
        UserActivityPolicyState? userActivityPolicyState = null,
        BrowserSensingPolicyState? browserSensingState = null,
        WebcamPolicyState? webcamPolicyState = null,
        EmailDlpPolicyState? emailDlpPolicyState = null,
        IPolicyCapabilities? capabilities = null)
    {
        _capabilities = capabilities;
        _reapplyOnce = capabilities is not null;
        _webcamPolicyState = webcamPolicyState;
        _emailDlpPolicyState = emailDlpPolicyState;
        _browserSensingState = browserSensingState;
        _screenshotPolicyState = screenshotPolicyState;
        _userActivityPolicyState = userActivityPolicyState;
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _policyStore = policyStore;
        _usbEnforcer = usbEnforcer;
        _fileCopyEnforcer = fileCopyEnforcer;
        _printMonitor = printMonitor;
        _usbDeviceMonitor = usbDeviceMonitor;
        _bluetoothMonitor = bluetoothMonitor;
        _phishingDetectionState = phishingDetectionState;
        _clipboardPolicyState = clipboardPolicyState;
        _screenTextPolicyState = screenTextPolicyState;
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
                "Reconciling policy enforcement with last cached policy on startup (resolved_hash={Hash}). USB storage blocked={UsbBlocked}, file-copy blocking active={FileCopyBlocking}, print monitoring active={PrintWatching}.",
                cached.ResolvedHash,
                _usbEnforcer.IsCurrentlyBlocked(),
                _fileCopyEnforcer.IsCurrentlyBlocked(),
                _printMonitor.IsWatching);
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

        if (cached is not null && cached.ResolvedHash == response.ResolvedHash && !_reapplyOnce)
        {
            return cached;
        }

        _logger.LogInformation("Policy set changed (resolved_hash={Hash}). Applying.", response.ResolvedHash);
        response = WithoutUnsupported(response, out var unsupported);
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
            new PolicyAckRequest(response.Policies.ConvertAll(p => p.Id), response.ResolvedHash) { UnsupportedPolicies = unsupported },
            ct);

        _reapplyOnce = false;
        return response;
    }

    // Splits off the enabled policies this platform cannot carry out. They
    // are never applied, cached or acknowledged as applied; the manager is
    // told each one and why. Without a filter (Windows) nothing changes and
    // the ack has no such field.
    private PolicyResponse WithoutUnsupported(PolicyResponse response, out List<UnsupportedPolicyItem>? unsupported)
    {
        unsupported = null;
        if (_capabilities is null) return response;
        var keep = new List<PolicyItem>();
        unsupported = new List<UnsupportedPolicyItem>();
        foreach (var p in response.Policies)
        {
            if (p.Enabled && _capabilities.WhyUnsupported(p) is { } why)
            {
                _logger.LogWarning("[POLICY] {Type} is NOT in effect on this endpoint: {Reason}", p.Type, why);
                unsupported.Add(new UnsupportedPolicyItem(p.Id, p.Type, why));
            }
            else
            {
                keep.Add(p);
            }
        }
        return response with { Policies = keep };
    }

    // Applies real enforcement for every policy type this agent knows how
    // to enforce (block_usb_storage, block_file_copy and the print policies) and logs every action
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

        // USB device security, applied after the legacy driver switch above
        // so device events report its current state. Monitoring (inventory
        // and events) runs whenever any USB policy applies; per-device
        // disabling only under block_usb_devices.
        var usb = UsbPolicySnapshot.FromPolicies(policy.Policies, policy.ResolvedHash);
        var usbDeviceResult = _usbDeviceMonitor.Apply(usb);
        _logger.Log(usbDeviceResult.Success ? LogLevel.Information : LogLevel.Error,
            "[POLICY] monitor_usb_devices = {Monitor}, block_usb_devices = {Block}, block_usb_storage (legacy, USBSTOR driver) = {Legacy}; " +
            "{Allowed} allowed / {Blocked} blocked device rule(s), blocked classes [{BlockedClasses}], allowed classes [{AllowedClasses}], unknown devices {Unknown}. {Detail}",
            usb.MonitorUsbDevices, usb.BlockUsbDevices, usb.LegacyBlockUsbStorage, usb.Settings.AllowedDevices.Count, usb.Settings.BlockedDevices.Count,
            string.Join(",", usb.Settings.BlockedClasses.Order()), string.Join(",", usb.Settings.AllowedClasses.Order()), usb.Settings.UnknownDeviceAction,
            usbDeviceResult.Detail);

        // Bluetooth device security: inventory / events whenever either policy
        // applies; post-pairing remediation only under block_bluetooth_devices.
        // Pairing requests themselves can't be intercepted from a service.
        var bt = BluetoothPolicySnapshot.FromPolicies(policy.Policies, policy.ResolvedHash);
        var btResult = _bluetoothMonitor.Apply(bt);
        var bs = bt.Settings;
        _logger.Log(btResult.Success ? LogLevel.Information : LogLevel.Error,
            "[POLICY] monitor_bluetooth_devices = {Monitor}, block_bluetooth_devices = {Block} (post-pairing remediation: {Remediation}); " +
            "{Allowed} allowed / {Blocked} blocked device rule(s), blocked categories [{BlockedCategories}], require approval {Approval}, " +
            "unknown {Unknown}, alert at risk {AlertRisk}; pairing-request interception {Requests}. {Detail}",
            bt.MonitorBluetoothDevices, bt.BlockBluetoothDevices, bs.Remediation, bs.AllowedDevices.Count, bs.BlockedDevices.Count,
            string.Join(",", bs.BlockedCategories.Order()), bs.RequireApproval, bs.UnknownDeviceAction, bs.AlertMinRisk,
            BluetoothCapabilities.PairingRequestMonitoring, btResult.Detail);

        // Browser upload security (Phase 1): BrowserUploadDetector reads the
        // cached policy per observation; this only reports what applies.
        // Nothing is enforced -- "block" is recorded as a decision only.
        var bu = BrowserUploadPolicySnapshot.FromPolicies(policy.Policies, policy.ResolvedHash);
        if (_browserSensingState is not null)
        {
            _browserSensingState.UploadsActive = bu.Active; // file dialogs, sensed by the session helper
        }
        _logger.LogInformation(
            "[POLICY] monitor_browser_uploads = {Active} (action {Action}, scope {Scope}, min classification {MinClass}, {Detectors} PII detector(s), " +
            "{BlockedDest} blocked / {AllowedDest} allowed destination(s), incomplete scan {Incomplete}, unknown destination {UnknownDest}); " +
            "enforcement {Enforcement} (fallback {Fallback}, decision timeout {Timeout} ms).",
            bu.Active, bu.Settings.Action, bu.Settings.AllFiles ? "all_files" : "monitored_extensions", bu.Settings.MinClassification,
            bu.Settings.PiiDetectors.Count, bu.Settings.BlockedDestinations.Count, bu.Settings.AllowedDestinations.Count,
            bu.Settings.IncompleteScanAction, bu.Settings.UnknownDestinationAction, bu.Settings.Enforcement, bu.Settings.FallbackMode,
            bu.Settings.DecisionTimeoutMs);
        if (bu.Active && bu.Settings.Action == BrowserUploadActions.Block && !bu.Settings.ExtensionEnforcement)
        {
            _logger.LogWarning("[POLICY] monitor_browser_uploads is set to block without extension enforcement: block decisions are recorded and warned only.");
        }
        else if (bu.Active && bu.Settings.ExtensionEnforcement)
        {
            _logger.LogInformation("[POLICY] Browser uploads are enforced by the Aegis-DLP browser extension (Chrome / Edge; file inputs, drag and drop, paste). " +
                "Other browsers and upload paths are not covered.");
        }

        // Network monitoring (Phase 1): NetworkMonitor reads the cached policy
        // itself; this only reports what applies. Monitoring and alerting
        // only -- no firewall change, no blocking.
        var net = NetworkPolicySnapshot.FromPolicies(policy.Policies);
        _logger.LogInformation(
            "[POLICY] monitor_network = {Active} (poll {Interval}s, tcp {Tcp}, udp {Udp}, ETW connections {Etw}, DNS {Dns}, " +
            "{Blocked} blocked / {Allowed} allowed IP rule(s), {BlockedDomains} blocked domain(s)); alerting only.",
            net.Active, net.Settings.PollIntervalSeconds, net.Settings.Tcp, net.Settings.Udp, net.Settings.EtwConnections, net.Settings.DnsMonitoring,
            net.Settings.BlockedIps.Count, net.Settings.AllowedIps.Count, net.Settings.BlockedDomains.Count);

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

        // Print security: one snapshot of the three print policies, applied
        // atomically. Monitoring, inspection and enforcement are separate
        // switches (see PrintPolicySnapshot); legacy block_printing keeps its
        // block-every-job behavior and wins over the others.
        var print = PrintPolicySnapshot.FromPolicies(policy.Policies, policy.ResolvedHash);
        var printResult = _printMonitor.Apply(print);
        var ps = print.Settings;
        if (printResult.Success)
        {
            _logger.LogInformation(
                "[POLICY] monitor_printing = {Monitor}, block_sensitive_printing = {Block}, block_printing (legacy, blocks every job) = {Legacy}; " +
                "inspection {Inspect}, {Detectors} detector(s), min confidence {MinConfidence}, block at risk {BlockRisk}, alert at risk {AlertRisk}, " +
                "actions sensitive/suspicious/unclassified/default = {Sensitive}/{Suspicious}/{Unclassified}/{Default}. {Detail}",
                print.MonitorPrinting, print.BlockSensitivePrinting, print.LegacyBlockPrinting, print.InspectionActive, ps.Detectors.Count,
                ps.MinConfidence, ps.BlockMinRisk, ps.AlertMinRisk, ps.SensitiveAction, ps.SuspiciousAction, ps.UnclassifiedAction, ps.DefaultAction,
                printResult.Detail);
        }
        else
        {
            _logger.LogError("[POLICY] Failed to apply print security policies: {Detail}", printResult.Detail);
        }

        // No OS-level action here, so nothing to fail -- this just flips
        // the in-memory flag PhishingUrlDetector reads at the top of every
        // tick before doing any browser polling at all. Detection/logging
        // only, same discipline as browser upload detection: this is never
        // an enforcement channel like the three above it.
        var phishingItem = policy.Policies.Find(p => p.Type == "detect_phishing_url");
        var shouldDetectPhishing = phishingItem?.Enabled ?? false;
        var phishingSettings = PhishingAnalysisSettings.From(phishingItem?.PhishingConfig);
        _phishingDetectionState.Settings = phishingSettings;
        var emailSettings = EmailPhishingSettings.From(phishingItem?.PhishingConfig);
        _phishingDetectionState.EmailSettings = emailSettings;
        _logger.LogInformation(
            "[POLICY] email phishing scanning = {Email} (email model {Model}, URL checks {Urls}, min confidence {MinConfidence}, min alert risk {MinAlertRisk}).",
            shouldDetectPhishing && emailSettings.Enabled, emailSettings.ModelEnabled, emailSettings.UrlChecksEnabled,
            emailSettings.MinConfidence, emailSettings.MinAlertRisk);
        _phishingDetectionState.PolicyId = phishingItem?.Id;
        _phishingDetectionState.Enabled = shouldDetectPhishing;
        _logger.LogInformation(
            "[POLICY] detect_phishing_url = {ShouldDetect} (ML {Ml}, PhishTank {PhishTank}, min confidence {MinConfidence}, min alert risk {MinAlertRisk}).",
            shouldDetectPhishing, phishingSettings.MlEnabled, phishingSettings.PhishTankEnabled,
            phishingSettings.MinConfidence, phishingSettings.MinAlertRisk);

        // Clipboard and screen-text switches: in-memory flags only, like
        // detect_phishing_url above, so nothing here can fail. The
        // clipboard/screen pipelines read them before touching the
        // clipboard or the screen at all.
        // Clipboard security is configured only by its own two policies
        // (clipboard_config); it does not depend on pii_discovery.
        var clipboard = ClipboardPolicySnapshot.FromPolicies(policy.Policies, policy.ResolvedHash);
        _clipboardPolicyState.Apply(clipboard);
        var clipboardSettings = clipboard.EffectiveSettings;
        _logger.LogInformation(
            "[POLICY] monitor_clipboard = {Monitor}, block_sensitive_clipboard = {Block} (clipboard monitoring active = {Active}; " +
            "{Detectors} detector(s), min confidence {MinConfidence}, min risk {MinRisk}, block mode {Mode}, {Allowed} allowed / {Blocked} blocked app(s), enforcement {Enforcement}).",
            clipboard.MonitorClipboardPolicy, clipboard.BlockSensitiveClipboardPolicy, clipboard.MonitoringActive,
            clipboardSettings.Detection.EnabledDetectors.Count, clipboardSettings.Detection.MinConfidence, clipboardSettings.MinRisk,
            clipboardSettings.BlockMode, clipboardSettings.AllowedApps.Count, clipboardSettings.BlockedApps.Count, clipboardSettings.Enforcement);
        if (clipboard.MonitoringImpliedByBlocking)
        {
            _logger.LogWarning(
                "[POLICY] block_sensitive_clipboard is enabled without monitor_clipboard -- clipboard monitoring is turned on anyway, " +
                "because paste blocking can only act on clipboard content monitoring has scanned.");
        }

        var detectScreenText = ScreenTextPolicyState.IsEnabledIn(policy.Policies);
        _screenTextPolicyState.Enabled = detectScreenText;
        _logger.LogInformation("[POLICY] detect_screen_text = {Enabled}.", detectScreenText);

        // Screenshot security: in-memory switch read by the session helper
        // supervisor, the detection service and the application monitor.
        // Enforcement (shortcut suppression, clipboard clearing) only under
        // block_screenshots and only where its config asks for it.
        var screenshots = ScreenshotPolicySnapshot.FromPolicies(policy.Policies, policy.ResolvedHash);
        _screenshotPolicyState?.Apply(screenshots);
        var ss = screenshots.Settings;
        _logger.LogInformation(
            "[POLICY] monitor_screenshots = {Monitor}, block_screenshots = {Block} (mode {Mode}; {Detect} shortcut(s) detected, {Suppressed} suppressed; " +
            "applications {Apps}; clipboard images {Images} -> {ImageAction}; sensitive screen {Sensitive}; {Excluded} excluded user(s)).",
            screenshots.MonitorPolicy, screenshots.BlockPolicy, screenshots.EnforcementMode, ss.DetectShortcuts.Count, ss.BlockShortcuts.Count,
            ss.MonitorApplications, ss.ClipboardImageDetection, ss.ClipboardImageAction, ss.SensitiveScreenDetection, ss.ExcludedUsers.Count);

        // User activity monitoring: metadata only (sessions, idle, foreground
        // application time). Read by UserActivityMonitor and the helper
        // supervisor; nothing is enforced.
        var userActivity = UserActivityPolicySnapshot.FromPolicies(policy.Policies);
        _userActivityPolicyState?.Apply(userActivity);
        var ua = userActivity.Settings;
        _logger.LogInformation(
            "[POLICY] monitor_user_activity = {Active} (sessions {Sessions}, idle {Idle} after {Threshold}s, applications {Apps}; {Excluded} excluded user(s)).",
            userActivity.Active, ua.TrackSessions, ua.TrackIdle, ua.IdleThresholdSeconds, ua.TrackApplications, ua.ExcludedUsers.Count);

        // Webcam security: log only, or blackout. The camera is opened by the session
        // helper's worker, and only in the active, unlocked console session.
        var webcam = WebcamPolicySnapshot.FromPolicies(policy.Policies, policy.ResolvedHash);
        _webcamPolicyState?.Apply(webcam);
        _logger.LogInformation(
            "[POLICY] monitor_webcam = {Active} ({Mode}; camera {Camera}, every {Interval}s, throttle {Throttle}s; {Monitored} monitored / {Excluded} excluded user(s)).",
            webcam.Active, webcam.Settings.Blackout ? $"blackout {webcam.Settings.BlackoutSeconds}s" : "log only", webcam.Settings.CameraId, webcam.Settings.DetectionIntervalSeconds, webcam.Settings.ThrottleSeconds,
            webcam.Settings.MonitoredUsers.Count, webcam.Settings.ExcludedUsers.Count);

        // Outbound email DLP over the pickup folder (EmailDlpWorker).
        var emailDlp = EmailDlpPolicySnapshot.FromPolicies(policy.Policies);
        _emailDlpPolicyState?.Apply(emailDlp);
        _logger.LogInformation(
            "[POLICY] email_dlp = {Active} ({Action}; {Types}; {Internal} internal / {Trusted} trusted domain(s), learn after {Learn}, notify sender {Notify}).",
            emailDlp.Enabled, emailDlp.Settings.Quarantine ? "quarantine" : "alert", string.Join(",", emailDlp.Settings.DetectionTypes),
            emailDlp.Settings.InternalDomains.Count, emailDlp.Settings.TrustedDomains.Count, emailDlp.Settings.LearnTrustedAfter,
            emailDlp.Settings.NotifySender);

        foreach (var item in policy.Policies)
        {
            if (item.Type != "block_usb_storage" && item.Type != "block_file_copy" && item.Type != "detect_phishing_url"
                && item.Type != UsbPolicyTypes.MonitorUsbDevices && item.Type != UsbPolicyTypes.BlockUsbDevices
                && item.Type != BluetoothPolicyTypes.MonitorBluetoothDevices && item.Type != BluetoothPolicyTypes.BlockBluetoothDevices
                && item.Type != PrintPolicyTypes.LegacyBlockPrinting && item.Type != PrintPolicyTypes.MonitorPrinting
                && item.Type != PrintPolicyTypes.BlockSensitivePrinting
                && item.Type != ClipboardPolicySnapshot.MonitorClipboardType
                && item.Type != ClipboardPolicySnapshot.BlockSensitiveClipboardType
                && item.Type != ScreenTextPolicyState.DetectScreenTextType
                && item.Type != BrowserUploadPolicyTypes.MonitorBrowserUploads
                && item.Type != NetworkPolicyTypes.MonitorNetwork
                && item.Type != ScreenshotPolicyTypes.Monitor && item.Type != ScreenshotPolicyTypes.Block
                && item.Type != "monitor_user_activity"
                && item.Type != WebcamPolicyTypes.MonitorWebcam
                && item.Type != EmailDlpPolicyTypes.EmailDlp)
            {
                _logger.LogInformation(
                    "[POLICY] {Type} = {Enabled} (no enforcement implemented for this type yet).",
                    item.Type,
                    item.Enabled);
            }
        }

        return usbResult.Success && usbDeviceResult.Success && btResult.Success && fileCopyResult.Success && printResult.Success;
    }
    // Forces an immediate policy fetch-and-reapply, bypassing the normal
// resolved_hash-unchanged short-circuit in PollOnceAsync -- used by
// RemoteCommandWorker for the refresh_policy remote command. Reuses the
// exact same fetch/apply/save/ack path the poll loop uses (not a
// lightweight duplicate) so a forced refresh behaves identically to a
// real poll cycle picking up a change, just on demand.
  public async Task<bool> RefreshNowAsync(CancellationToken ct)
    {
        var identity = _configStore.Load();
        if (identity is null)
        {
            _logger.LogWarning("[refresh_policy] Not registered with the manager yet -- cannot refresh.");
            return false;
        }

        try
        {
            var response = await _api.GetPolicyAsync(identity.ApiToken, ct);
            _logger.LogInformation("[refresh_policy] Forcing immediate policy refresh (resolved_hash={Hash}).", response.ResolvedHash);

            response = WithoutUnsupported(response, out var unsupported);
            var applied = ApplyEffectivePolicies(response);
            if (!applied)
            {
                _logger.LogError("[refresh_policy] Enforcement failed during forced refresh -- NOT saving or acknowledging.");
                return false;
            }

            _policyStore.Save(response);
            await _api.AckPolicyAsync(
                identity.ApiToken,
                new PolicyAckRequest(response.Policies.ConvertAll(p => p.Id), response.ResolvedHash) { UnsupportedPolicies = unsupported },
                ct);

            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[refresh_policy] Forced policy refresh failed.");
            return false;
        }
    }
}


