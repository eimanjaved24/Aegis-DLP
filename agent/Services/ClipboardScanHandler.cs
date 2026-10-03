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
// counts and types only. Paste and screen-text reports are not accepted in
// this build (nothing produces them) and are dropped by the base class.
public sealed class ClipboardScanHandler : StatusOnlySessionHelperHandler
{
    public const string PiiDiscoveryType = "pii_discovery";
    private const string BulkScope = "this clipboard content";

    private readonly ClipboardPolicyState _clipboardPolicy;
    private readonly PhishingDetectionState _phishing;
    private readonly Func<string, bool> _isKnownBad;
    private readonly Func<PolicyResponse?> _loadPolicy;
    private readonly EncryptedEventQueue<ClipboardEventItem> _queue;
    private readonly ILogger _logger;
    private readonly Func<DateTimeOffset> _now;
    private readonly PiiDetectorConfigCache _detectorConfigs;
    private readonly object _sequenceLock = new();
    private readonly Dictionary<int, uint> _lastSequence = new();

    public ClipboardScanHandler(
        ClipboardPolicyState clipboardPolicy,
        PhishingDetectionState phishing,
        PhishingBlocklistFeed blocklistFeed,
        PolicyStore policyStore,
        ClipboardEventQueue queue,
        ILogger<ClipboardScanHandler> logger)
        : this(clipboardPolicy, phishing, blocklistFeed.IsKnownBad, policyStore.Load, queue, logger, null)
    {
    }

    internal ClipboardScanHandler(
        ClipboardPolicyState clipboardPolicy,
        PhishingDetectionState phishing,
        Func<string, bool> isKnownBad,
        Func<PolicyResponse?> loadPolicy,
        EncryptedEventQueue<ClipboardEventItem> queue,
        ILogger logger,
        Func<DateTimeOffset>? now)
        : base(logger)
    {
        _clipboardPolicy = clipboardPolicy;
        _phishing = phishing;
        _isKnownBad = isKnownBad;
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
            await channel.SendAsync(new ClipboardVerdict(message.Sequence, false, null, null), ct);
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
                if (PhishingHostClassifier.Classify(host, _isKnownBad) is { } verdict)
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

        // The verdict is for future paste handling; only PII makes content
        // "sensitive" (clipboard_events allows paste rows for PII only).
        var first = piiMatches.FirstOrDefault();
        await channel.SendAsync(first is null
            ? new ClipboardVerdict(message.Sequence, false, null, null)
            : new ClipboardVerdict(message.Sequence, true,
                TextLimits.Cap(first.DetectionType, SessionHelperProtocol.MaxDetectionTypeChars),
                TextLimits.Cap(first.MaskedValue, SessionHelperProtocol.MaxMaskedValueChars)), ct);
    }

    public override void OnDisconnected(InteractiveSessionInfo session)
    {
        lock (_sequenceLock)
        {
            _lastSequence.Remove(session.SessionId);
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
