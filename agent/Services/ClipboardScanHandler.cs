using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// The service's clipboard pipeline: what a session helper reports about the
// clipboard is scanned here, in the service, with the product's existing
// detectors, and only their output is kept.
//
//   policy gate -> sequence check -> PiiDiscoveryDetector (pii_discovery's
//   own detector/custom-rule settings) + PhishingHostClassifier
//   (detect_phishing_url; the shared, already-refreshed blocklist feed and
//   TyposquatHeuristic) -> ClipboardEventItem (masked values / hosts only)
//   -> ClipboardEventQueue (DPAPI) -> verdict back to the helper.
//
// Gates, every one checked here against the service's own current state --
// never trusting that the helper applied the policy it was sent:
//   * monitor_clipboard / block_sensitive_clipboard: off -> dropped unscanned.
//   * PII: only with an enabled pii_discovery policy, and only its
//     detectors and custom rules (its location scoping is about files and
//     has no meaning here). No pii_discovery policy -> no PII scan at all.
//   * URLs: only while detect_phishing_url is on.
//   * A sequence number not newer than the last one seen from that
//     session's helper is a duplicate and is dropped.
//
// The clipboard text exists only for the duration of the scan: it is never
// logged, stored, queued, put in an exception, or sent anywhere. Logs carry
// counts and types only.
//
// Blocked pastes (block_sensitive_clipboard): the service remembers, per
// session, the one clipboard sequence it found sensitive and its own masked
// finding. Any newer clipboard change from that session forgets it at once.
// A paste report from the helper is accepted only if blocking is on, the
// helper says it intercepted the paste, and the sequence is exactly that
// remembered one, recorded in the CURRENT blocking period (see
// ClipboardPolicyState.BlockingActive(out generation)): turning blocking off
// and on again, or a finding made while only monitoring, never backs a
// report. The paste_blocked event is built from the service's own
// finding -- nothing about sensitivity is taken from the helper, which
// supplies only the sequence and the destination executable name. One
// event per session+sequence per PasteEventInterval. Screen-text reports
// are not accepted in this build and are dropped by the base class.
public sealed class ClipboardScanHandler : StatusOnlySessionHelperHandler
{
    public const string PiiDiscoveryType = "pii_discovery";
    private const string BulkScope = "this clipboard content";

    private readonly ClipboardPolicyState _clipboardPolicy;
    private readonly PhishingDetectionState _phishing;
    private readonly PhishingAnalyzer _phishingAnalyzer;
    private readonly Func<PolicyResponse?> _loadPolicy;
    private readonly EncryptedEventQueue<ClipboardEventItem> _queue;
    private readonly ILogger _logger;
    private readonly Func<DateTimeOffset> _now;
    private readonly PiiDetectorConfigCache _detectorConfigs;
    public static readonly TimeSpan PasteEventInterval = TimeSpan.FromSeconds(2);

    private readonly object _sequenceLock = new();
    private readonly Dictionary<int, uint> _lastSequence = new();
    // Per session: the clipboard sequence found sensitive, with the finding.
    private readonly Dictionary<int, (uint Sequence, TextFinding Finding, long BlockingGeneration)> _sensitive = new();
    private readonly Dictionary<int, (uint Sequence, DateTimeOffset At)> _lastPasteEvent = new();

    public ClipboardScanHandler(
        ClipboardPolicyState clipboardPolicy,
        PhishingDetectionState phishing,
        PhishingAnalyzer phishingAnalyzer,
        PolicyStore policyStore,
        ClipboardEventQueue queue,
        ILogger<ClipboardScanHandler> logger)
        : this(clipboardPolicy, phishing, phishingAnalyzer, policyStore.Load, queue, logger, null)
    {
    }

    // Tests: a host predicate as the only feed, the shipped model.
    internal ClipboardScanHandler(
        ClipboardPolicyState clipboardPolicy,
        PhishingDetectionState phishing,
        Func<string, bool> isKnownBad,
        Func<PolicyResponse?> loadPolicy,
        EncryptedEventQueue<ClipboardEventItem> queue,
        ILogger logger,
        Func<DateTimeOffset>? now)
        : this(clipboardPolicy, phishing,
            new PhishingAnalyzer(new HostPredicateThreatLookup(isKnownBad), PhishingMlModel.Shared),
            loadPolicy, queue, logger, now)
    {
    }

    internal ClipboardScanHandler(
        ClipboardPolicyState clipboardPolicy,
        PhishingDetectionState phishing,
        PhishingAnalyzer phishingAnalyzer,
        Func<PolicyResponse?> loadPolicy,
        EncryptedEventQueue<ClipboardEventItem> queue,
        ILogger logger,
        Func<DateTimeOffset>? now)
        : base(logger)
    {
        _clipboardPolicy = clipboardPolicy;
        _phishing = phishing;
        _phishingAnalyzer = phishingAnalyzer;
        _loadPolicy = loadPolicy;
        _queue = queue;
        _logger = logger;
        _now = now ?? (() => DateTimeOffset.UtcNow);
        _detectorConfigs = new PiiDetectorConfigCache(logger);
    }

    public override async Task OnClipboardChangedAsync(
        InteractiveSessionInfo session, ClipboardChanged message, ISessionHelperChannel channel, CancellationToken ct)
    {
        var clipboard = _clipboardPolicy.Current;
        if (!clipboard.MonitoringActive)
        {
            _logger.LogDebug("[CLIPBOARD] Session {Session}: change dropped unscanned -- clipboard monitoring is off.", session.SessionId);
            return;
        }

        if (!AcceptSequence(session.SessionId, message.Sequence))
        {
            _logger.LogDebug("[CLIPBOARD] Session {Session}: change {Sequence} is not newer than the last one seen; ignored.",
                session.SessionId, message.Sequence);
            return;
        }

        if (message.Kind != ClipboardContent.Text || message.Text is null)
        {
            await channel.SendAsync(new ClipboardVerdict(message.Sequence, false), ct);
            return;
        }

        var policy = _loadPolicy();
        var provenance = new TextFindingProvenance(session.SessionId, session.UserName, ClipboardPolicyId(policy, clipboard), _now());
        var events = new List<ClipboardEventItem>();

        var piiMatches = ScanForPii(session, message.Text, policy);
        foreach (var match in piiMatches)
        {
            events.Add(ClipboardEventItem.Copy(TextFinding.FromPii(match), provenance));
        }
        var piiEvents = events.Count;

        if (_phishing.Enabled)
        {
            foreach (var host in FreeTextUrlExtractor.Extract(message.Text).Hosts)
            {
                if (PhishingHostClassifier.Classify(host, _phishingAnalyzer, _phishing.Settings) is { } verdict)
                {
                    events.Add(ClipboardEventItem.Copy(TextFinding.FromPhishing(verdict), provenance));
                }
            }
        }

        foreach (var item in events)
        {
            _queue.Enqueue(item);
        }

        if (events.Count > 0)
        {
            _logger.LogInformation(
                "[CLIPBOARD] Session {Session}: change {Sequence}: {Pii} PII finding(s), {Urls} flagged URL host(s) queued{Truncated}.",
                session.SessionId, message.Sequence, piiEvents, events.Count - piiEvents,
                message.TextTruncated ? " (text was cut at the size limit)" : "");
        }

        // The verdict drives paste enforcement in the helper; only PII makes
        // content "sensitive" (clipboard_events allows paste rows for PII
        // only). It says nothing about the finding itself; the service keeps
        // the finding for a later paste_blocked event.
        if (piiMatches.Count > 0)
        {
            _clipboardPolicy.BlockingActive(out var generation);
            lock (_sequenceLock)
            {
                if (_lastSequence.TryGetValue(session.SessionId, out var latest) && latest == message.Sequence)
                {
                    _sensitive[session.SessionId] = (message.Sequence, TextFinding.FromPii(piiMatches[0]), generation);
                }
            }
        }
        await channel.SendAsync(new ClipboardVerdict(message.Sequence, piiMatches.Count > 0), ct);
    }

    public override Task OnPasteAttemptedAsync(InteractiveSessionInfo session, PasteAttempted message, CancellationToken ct)
    {
        if (!_clipboardPolicy.BlockingActive(out var currentGeneration))
        {
            _logger.LogDebug("[CLIPBOARD] Session {Session}: paste report dropped -- block_sensitive_clipboard is off.", session.SessionId);
            return Task.CompletedTask;
        }
        if (!message.Intercepted)
        {
            // This build's helper only reports pastes it blocked.
            _logger.LogWarning("[CLIPBOARD] Session {Session}: helper reported a paste it did not block; ignored.", session.SessionId);
            return Task.CompletedTask;
        }

        TextFinding finding;
        var now = _now();
        lock (_sequenceLock)
        {
            if (!_sensitive.TryGetValue(session.SessionId, out var sensitive) || sensitive.Sequence != message.Sequence)
            {
                _logger.LogWarning(
                    "[CLIPBOARD] Session {Session}: paste report for clipboard change {Sequence}, which the service has not found sensitive; ignored.",
                    session.SessionId, message.Sequence);
                return Task.CompletedTask;
            }
            if (sensitive.BlockingGeneration != currentGeneration)
            {
                _logger.LogWarning(
                    "[CLIPBOARD] Session {Session}: paste report for clipboard change {Sequence}, judged before paste blocking was last switched on; ignored.",
                    session.SessionId, message.Sequence);
                return Task.CompletedTask;
            }
            if (_lastPasteEvent.TryGetValue(session.SessionId, out var last) && last.Sequence == message.Sequence && now - last.At < PasteEventInterval)
            {
                return Task.CompletedTask;
            }
            _lastPasteEvent[session.SessionId] = (message.Sequence, now);
            finding = sensitive.Finding;
        }

        var destination = SanitizeForLog(message.DestinationProcess);
        if (destination.Length == 0)
        {
            destination = ClipboardHelperSensors.UnknownProcess;
        }
        var policyId = _loadPolicy()?.Policies
            .FirstOrDefault(p => p.Type == ClipboardPolicySnapshot.BlockSensitiveClipboardType && p.Enabled)?.Id;
        var provenance = new TextFindingProvenance(session.SessionId, session.UserName, policyId, now);

        _queue.Enqueue(ClipboardEventItem.Paste(finding, provenance, blocked: true, destination,
            destinationLabel: PasteDestinationLabels.ForProcess(destination)));
        _logger.LogInformation("[CLIPBOARD] Session {Session}: blocked a paste of sensitive clipboard content (change {Sequence}) into {Process}.",
            session.SessionId, message.Sequence, destination);
        return Task.CompletedTask;
    }

    public override void OnDisconnected(InteractiveSessionInfo session)
    {
        lock (_sequenceLock)
        {
            _lastSequence.Remove(session.SessionId);
            _sensitive.Remove(session.SessionId);
            _lastPasteEvent.Remove(session.SessionId);
        }
    }

    private List<PiiDiscoveryDetector.DetectionMatch> ScanForPii(InteractiveSessionInfo session, string text, PolicyResponse? policy)
    {
        var pii = policy?.Policies.FirstOrDefault(p => p.Type == PiiDiscoveryType && p.Enabled);
        if (policy is null || pii?.DiscoveryConfig is not { } config)
        {
            return new(); // no enabled pii_discovery policy: no PII detector runs
        }

        try
        {
            var detector = _detectorConfigs.Get(policy.ResolvedHash, pii.Id, config);
            return PiiMatchReporting.CollapseBulkMatches(PiiDiscoveryDetector.Scan(text, detector), BulkScope).ToList();
        }
        catch (Exception ex)
        {
            // Type only: a regex timeout exception carries the input text.
            _logger.LogWarning("[CLIPBOARD] Session {Session}: PII scan failed ({Error}); no PII findings for this change.",
                session.SessionId, ex.GetType().Name);
            return new();
        }
    }

    // Serial-number comparison, so a wrapped uint still counts as newer.
    private bool AcceptSequence(int sessionId, uint sequence)
    {
        lock (_sequenceLock)
        {
            if (_lastSequence.TryGetValue(sessionId, out var last) && unchecked(sequence - last) is 0 or >= 0x8000_0000u)
            {
                return false;
            }
            _lastSequence[sessionId] = sequence;
            _sensitive.Remove(sessionId); // new content: whatever was sensitive is no longer on the clipboard
            return true;
        }
    }

    // The policy that made this observation happen: monitor_clipboard, or
    // block_sensitive_clipboard when only that one is on.
    private static string? ClipboardPolicyId(PolicyResponse? policy, ClipboardPolicySnapshot clipboard)
    {
        var type = clipboard.MonitorClipboardPolicy
            ? ClipboardPolicySnapshot.MonitorClipboardType
            : ClipboardPolicySnapshot.BlockSensitiveClipboardType;
        return policy?.Policies.FirstOrDefault(p => p.Type == type && p.Enabled)?.Id;
    }
}
