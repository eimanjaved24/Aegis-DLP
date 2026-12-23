using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// The service's clipboard security pipeline. What a session helper reports
// about the clipboard is judged here, in the service, by clipboard
// security's OWN components -- it does not use the PII discovery engine or
// the pii_discovery policy:
//
//   helper (WindowsClipboardReader: text/HTML/RTF/files/image metadata)
//     -> policy gate (monitor_clipboard / block_sensitive_clipboard)
//     -> sequence check (duplicates / stale changes dropped)
//     -> ClipboardSensitiveDetector (credentials, secrets, financial,
//        identity, authentication codes, sensitive file names) + suspicious
//        URLs via the shared PhishingAnalyzer
//     -> ClipboardContentClassifier (content kind + semantic text type)
//     -> ClipboardRiskScorer (content / operation / destination / behaviour)
//     -> clipboard_config (min confidence, min risk, category handling,
//        allowed/blocked apps, block mode)
//     -> verdict to the helper (sensitive? block?)
//     -> ClipboardEventItem (masked findings only) -> ClipboardEventQueue
//        (DPAPI) -> manager clipboard_events -> incident + alert.
//
// Gates, every one checked here against the service's own current state --
// never trusting that the helper applied the policy it was sent:
//   * monitor_clipboard / block_sensitive_clipboard both off -> dropped
//     unscanned. (block_sensitive_clipboard alone implies monitoring.)
//   * A sequence number not newer than the last one seen from that
//     session's helper is a duplicate and is dropped.
//   * Detectors, thresholds and handling come from clipboard_config only.
//
// The clipboard text exists only for the duration of the scan: it is never
// logged, stored, queued, put in an exception, or sent anywhere. Logs carry
// counts and detector names only.
//
// Pastes: the service remembers, per session, the one clipboard sequence it
// found sensitive, with its own masked findings. Any newer clipboard change
// from that session forgets it at once. A paste report from the helper is
// accepted only for exactly that sequence. A BLOCKED report additionally
// needs blocking on, a blocking verdict, and a finding recorded in the
// current blocking period (ClipboardPolicyState.BlockingActive(out
// generation)). The event is built from the service's own findings --
// nothing about sensitivity is taken from the helper, which supplies only
// the sequence, the destination executable name, whether it intercepted
// the paste and how the paste arrived. One event per session + sequence +
// destination + outcome per PasteEventInterval.
public sealed class ClipboardScanHandler : StatusOnlySessionHelperHandler
{
    public static readonly TimeSpan PasteEventInterval = TimeSpan.FromSeconds(2);
    public static readonly TimeSpan BehaviorWindow = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan RapidPasteWindow = TimeSpan.FromSeconds(10);
    public const int LargeVolumeChars = 10_000;
    public const int LargeVolumeFindings = 20;
    public const int LargeVolumeFiles = 10;

    private readonly ClipboardPolicyState _clipboardPolicy;
    private readonly PhishingDetectionState _phishing;
    private readonly PhishingAnalyzer _phishingAnalyzer;
    private readonly EncryptedEventQueue<ClipboardEventItem> _queue;
    private readonly ILogger _logger;
    private readonly Func<DateTimeOffset> _now;

    private sealed record SensitiveContent(
        uint Sequence,
        IReadOnlyList<ClipboardFinding> Findings,
        ClipboardClassification Classification,
        ClipboardContentMeta Meta,
        bool Block,
        long BlockingGeneration,
        DateTimeOffset CopiedAt);

    private sealed class SessionBehavior
    {
        public readonly Queue<DateTimeOffset> Copies = new();
        public readonly Queue<DateTimeOffset> Pastes = new();
    }

    private readonly object _sequenceLock = new();
    private readonly Dictionary<int, uint> _lastSequence = new();
    private readonly Dictionary<int, SensitiveContent> _sensitive = new();
    private readonly Dictionary<(int Session, uint Sequence, string Destination, bool Blocked), DateTimeOffset> _lastPasteEvent = new();
    private readonly Dictionary<int, SessionBehavior> _behavior = new();

    public ClipboardScanHandler(
        ClipboardPolicyState clipboardPolicy,
        PhishingDetectionState phishing,
        PhishingAnalyzer phishingAnalyzer,
        ClipboardEventQueue queue,
        ILogger<ClipboardScanHandler> logger,
        Enforcement.IEnforcementEngine? enforcement = null)
        : this(clipboardPolicy, phishing, phishingAnalyzer, (EncryptedEventQueue<ClipboardEventItem>)queue, logger, null)
    {
        EnforcementEngine = enforcement;
    }

    // Central Enforcement Engine: the helper suppresses a blocked paste in the
    // user's session; the service records the outcome it reported (a block
    // the helper did not carry out is recorded as failed).
    internal EndpointDlp.Agent.Services.Enforcement.IEnforcementEngine? EnforcementEngine { get; set; }

    // Tests: a host predicate as the only URL feed, the shipped model.
    internal ClipboardScanHandler(
        ClipboardPolicyState clipboardPolicy,
        PhishingDetectionState phishing,
        Func<string, bool> isKnownBad,
        EncryptedEventQueue<ClipboardEventItem> queue,
        ILogger logger,
        Func<DateTimeOffset>? now)
        : this(clipboardPolicy, phishing,
            new PhishingAnalyzer(new HostPredicateThreatLookup(isKnownBad), PhishingMlModel.Shared),
            queue, logger, now)
    {
    }

    internal ClipboardScanHandler(
        ClipboardPolicyState clipboardPolicy,
        PhishingDetectionState phishing,
        PhishingAnalyzer phishingAnalyzer,
        EncryptedEventQueue<ClipboardEventItem> queue,
        ILogger logger,
        Func<DateTimeOffset>? now)
        : base(logger)
    {
        _clipboardPolicy = clipboardPolicy;
        _phishing = phishing;
        _phishingAnalyzer = phishingAnalyzer;
        _queue = queue;
        _logger = logger;
        _now = now ?? (() => DateTimeOffset.UtcNow);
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

        var settings = clipboard.EffectiveSettings;
        var findings = Detect(session, message, settings);
        if (findings.Count == 0)
        {
            await channel.SendAsync(new ClipboardVerdict(message.Sequence, false), ct);
            return;
        }

        var now = _now();
        var formats = message.Formats ?? new ClipboardFormatInfo(
            HasUnicodeText: message.Text is not null, HasFiles: message.Files is not null, TextSource: message.Text is not null ? "unicode" : null);
        var classification = ClipboardContentClassifier.Classify(formats, message.Text, findings);
        var meta = ClipboardContentMeta.From(message, settings.IncludeFileNames);
        var behavior = RecordBehavior(session.SessionId, now, copy: true, findings, meta);
        var risk = ClipboardRiskScorer.Score(findings, ClipboardOperations.Copy, null, null, behavior);

        if (risk.Score < settings.MinRisk)
        {
            _logger.LogDebug("[CLIPBOARD] Session {Session}: change {Sequence}: risk {Risk} below the policy minimum {Min}; not reported.",
                session.SessionId, message.Sequence, risk.Score, settings.MinRisk);
            await channel.SendAsync(new ClipboardVerdict(message.Sequence, false), ct);
            return;
        }

        var blockingActive = _clipboardPolicy.BlockingActive(out var generation);
        var block = blockingActive && findings.Any(f => settings.HandlingFor(f.Category) == ClipboardHandling.Block);
        var provenance = new TextFindingProvenance(session.SessionId, session.UserName, clipboard.PolicyIdFor(blocked: false), now);
        _queue.Enqueue(ClipboardEventItem.ForOperation(ClipboardOperations.Copy, classification, findings, risk,
            ClipboardDecisions.Logged, "copy", null, null, meta, provenance, clipboard.PolicyHash));

        _logger.LogInformation(
            "[CLIPBOARD] Session {Session}: change {Sequence} ({Kind}/{TextType}): {Count} finding(s) [{Detectors}], risk {Risk} ({Band}), pastes {Action}{Truncated}.",
            session.SessionId, message.Sequence, classification.ContentKind, classification.TextType, findings.Count,
            string.Join(",", findings.Select(f => f.Detector).Distinct()), risk.Score, risk.Band,
            block ? "blocked by destination rules" : "reported",
            message.TextTruncated ? " (text was cut at the size limit)" : "");

        lock (_sequenceLock)
        {
            if (_lastSequence.TryGetValue(session.SessionId, out var latest) && latest == message.Sequence)
            {
                _sensitive[session.SessionId] = new SensitiveContent(message.Sequence, findings, classification, meta, block, generation, now);
            }
        }
        await channel.SendAsync(new ClipboardVerdict(message.Sequence, Sensitive: true, Block: block), ct);
    }

    private IReadOnlyList<ClipboardFinding> Detect(InteractiveSessionInfo session, ClipboardChanged message, ClipboardSecuritySettings settings)
    {
        var findings = new List<ClipboardFinding>();
        try
        {
            if (message.Text is not null)
            {
                findings.AddRange(ClipboardSensitiveDetector.Detect(message.Text, settings.Detection, UrlFindings));
            }
            if (message.Files is { Count: > 0 } files)
            {
                findings.AddRange(ClipboardSensitiveDetector.DetectFiles(files, settings.Detection));
            }
            if (message.Formats is { HasImage: true } f && settings.Detection.Enabled(ClipboardDetectors.Image))
            {
                findings.Add(new ClipboardFinding(ClipboardDetectors.Image, ClipboardCategories.Images, 1.0,
                    $"**** image {f.ImageWidth ?? 0}x{f.ImageHeight ?? 0} {f.ImageFormat ?? "bitmap"}", "image copied (pixels not read)"));
            }
        }
        catch (Exception ex)
        {
            // Type only: a regex timeout exception carries the input text.
            _logger.LogWarning("[CLIPBOARD] Session {Session}: clipboard detection failed ({Error}); no findings for this change.",
                session.SessionId, ex.GetType().Name);
            return Array.Empty<ClipboardFinding>();
        }
        return findings;
    }

    // Suspicious URLs through the shared phishing analyzer (blocklist feed,
    // typosquat heuristic, local model). Runs with clipboard's own
    // suspicious_url detector -- detect_phishing_url only contributes its
    // tuned settings when it is on.
    private IReadOnlyList<ClipboardFinding> UrlFindings(string text)
    {
        var settings = _phishing.Enabled ? _phishing.Settings : PhishingAnalysisSettings.Default;
        var findings = new List<ClipboardFinding>();
        foreach (var host in FreeTextUrlExtractor.Extract(text).Hosts)
        {
            if (PhishingHostClassifier.Classify(host, _phishingAnalyzer, settings) is not { } verdict)
            {
                continue;
            }
            var how = verdict.MatchType switch
            {
                PhishingUrlMatchType.Blocklist => $"listed on {verdict.BlocklistSource ?? "a"} blocklist",
                PhishingUrlMatchType.Typosquat => $"typosquat of {verdict.MatchedBrand}",
                _ => "scored as phishing by the URL classifier",
            };
            findings.Add(new ClipboardFinding(ClipboardDetectors.SuspiciousUrl, ClipboardCategories.Urls,
                Math.Round(Math.Clamp(verdict.Confidence ?? 0.8, 0, 1), 2),
                TextLimits.Cap(verdict.Host, 100) + "/****", "suspicious URL: " + how));
        }
        return findings;
    }

    public override Task OnPasteAttemptedAsync(InteractiveSessionInfo session, PasteAttempted message, CancellationToken ct)
    {
        var clipboard = _clipboardPolicy.Current;
        if (!clipboard.MonitoringActive)
        {
            _logger.LogDebug("[CLIPBOARD] Session {Session}: paste report dropped -- clipboard monitoring is off.", session.SessionId);
            return Task.CompletedTask;
        }
        var blockingActive = _clipboardPolicy.BlockingActive(out var currentGeneration);
        var settings = clipboard.EffectiveSettings;
        var destination = ClipboardApplications.Normalize(SanitizeForLog(message.DestinationProcess));
        var method = message.Method ?? PasteAttempted.Keyboard;
        var appDecision = ClipboardApplications.Decide(destination, settings.BlockedApps, settings.AllowedApps, settings.BlockMode);
        var now = _now();

        SensitiveContent sensitive;
        string reason;
        ClipboardBehavior behavior;
        lock (_sequenceLock)
        {
            if (!_sensitive.TryGetValue(session.SessionId, out var s) || s.Sequence != message.Sequence)
            {
                _logger.LogWarning(
                    "[CLIPBOARD] Session {Session}: paste report for clipboard change {Sequence}, which the service has not found sensitive; ignored.",
                    session.SessionId, message.Sequence);
                return Task.CompletedTask;
            }
            sensitive = s;

            if (message.Intercepted)
            {
                if (!blockingActive)
                {
                    _logger.LogDebug("[CLIPBOARD] Session {Session}: blocked-paste report dropped -- block_sensitive_clipboard is off.", session.SessionId);
                    return Task.CompletedTask;
                }
                if (!s.Block || s.BlockingGeneration != currentGeneration)
                {
                    _logger.LogWarning(
                        "[CLIPBOARD] Session {Session}: blocked-paste report for clipboard change {Sequence}, which has no blocking verdict in the current blocking period; ignored.",
                        session.SessionId, message.Sequence);
                    return Task.CompletedTask;
                }
                reason = appDecision.Decision == ClipboardApplications.Decision.Block ? appDecision.Reason : "helper_policy";
            }
            else
            {
                reason = !blockingActive ? "blocking_off"
                    : !s.Block ? "handling_log"
                    : appDecision.Decision == ClipboardApplications.Decision.Allow ? appDecision.Reason
                    : "not_intercepted";
            }

            var key = (session.SessionId, message.Sequence, destination, message.Intercepted);
            if (_lastPasteEvent.TryGetValue(key, out var last) && now - last < PasteEventInterval)
            {
                return Task.CompletedTask;
            }
            if (_lastPasteEvent.Count >= 256)
            {
                _lastPasteEvent.Clear();
            }
            _lastPasteEvent[key] = now;
            behavior = RecordBehaviorLocked(session.SessionId, now, copy: false, s.Findings, s.Meta) with
            {
                RapidCopyPaste = now - s.CopiedAt <= RapidPasteWindow,
            };
        }

        var operation = message.Intercepted ? ClipboardOperations.PasteBlocked : ClipboardOperations.Paste;
        var ruleApplied = appDecision.Reason is "blocked_app" or "allowed_app" ? appDecision : null;
        var risk = ClipboardRiskScorer.Score(sensitive.Findings, operation, destination, ruleApplied, behavior);
        if (!message.Intercepted && risk.Score < settings.MinRisk)
        {
            return Task.CompletedTask; // blocked pastes are always reported
        }

        if (message.Intercepted || reason == "not_intercepted")
        {
            RecordPasteEnforcement(session, message, destination, clipboard.PolicyIdFor(true), reason, now);
        }

        var provenance = new TextFindingProvenance(session.SessionId, session.UserName, clipboard.PolicyIdFor(message.Intercepted), now);
        _queue.Enqueue(ClipboardEventItem.ForOperation(operation, sensitive.Classification, sensitive.Findings, risk,
            message.Intercepted ? ClipboardDecisions.Blocked : ClipboardDecisions.Allowed, reason,
            destination, method, sensitive.Meta, provenance, clipboard.PolicyHash));
        _logger.LogInformation(
            "[CLIPBOARD] Session {Session}: {Outcome} a {Method} paste of sensitive clipboard content (change {Sequence}) into {Process} ({Reason}); risk {Risk} ({Band}).",
            session.SessionId, message.Intercepted ? "blocked" : "allowed", method, message.Sequence, destination, reason, risk.Score, risk.Band);
        return Task.CompletedTask;
    }

    // A blocked paste (helper suppressed it) or a paste that blocking should
    // have stopped but did not reach the helper's interception.
    private void RecordPasteEnforcement(InteractiveSessionInfo session, PasteAttempted message, string destination, string? policyId, string reason, DateTimeOffset now)
    {
        if (EnforcementEngine is null) return;
        try
        {
            EnforcementEngine.RecordModuleOutcome(new EndpointDlp.Agent.Services.Enforcement.EnforcementRequest
            {
                RequestId = Guid.NewGuid().ToString(),
                Origin = EndpointDlp.Agent.Services.Enforcement.EnforcementOrigins.ModuleReported,
                SourceModule = "clipboard",
                Action = EndpointDlp.Agent.Services.Enforcement.EnforcementActions.Block,
                TargetType = EndpointDlp.Agent.Services.Enforcement.EnforcementTargetTypes.ClipboardPaste,
                TargetId = $"session:{session.SessionId}|seq:{message.Sequence}|dest:{destination}",
                Policy = new EndpointDlp.Agent.Services.Enforcement.EnforcementPolicyRef(PolicyId: policyId, ReasonCode: reason),
                ReasonCode = reason,
                RequestedAt = now,
            }, message.Intercepted
                // Helper-reported suppression of the paste; no independent read-back exists.
                ? EndpointDlp.Agent.Services.Enforcement.AdapterOutcome.Success("paste_suppressed", "the session helper suppressed the paste", verified: false)
                : EndpointDlp.Agent.Services.Enforcement.AdapterOutcome.Fail("paste_not_intercepted",
                    "blocking applied but the paste was not intercepted (" + (message.Method ?? PasteAttempted.Keyboard) + ")", attempted: false),
                adapterName: "session-helper-clipboard");
        }
        catch (Exception)
        {
        }
    }

    public override void OnDisconnected(InteractiveSessionInfo session)
    {
        lock (_sequenceLock)
        {
            _lastSequence.Remove(session.SessionId);
            _sensitive.Remove(session.SessionId);
            _behavior.Remove(session.SessionId);
            foreach (var key in _lastPasteEvent.Keys.Where(k => k.Session == session.SessionId).ToList())
            {
                _lastPasteEvent.Remove(key);
            }
        }
    }

    private ClipboardBehavior RecordBehavior(int sessionId, DateTimeOffset now, bool copy, IReadOnlyList<ClipboardFinding> findings, ClipboardContentMeta meta)
    {
        lock (_sequenceLock)
        {
            return RecordBehaviorLocked(sessionId, now, copy, findings, meta);
        }
    }

    // Counts of sensitive copies/pastes in the last BehaviorWindow,
    // including this one. Timestamps only -- nothing about content.
    private ClipboardBehavior RecordBehaviorLocked(int sessionId, DateTimeOffset now, bool copy, IReadOnlyList<ClipboardFinding> findings, ClipboardContentMeta meta)
    {
        if (!_behavior.TryGetValue(sessionId, out var b))
        {
            _behavior[sessionId] = b = new SessionBehavior();
        }
        foreach (var q in new[] { b.Copies, b.Pastes })
        {
            while (q.Count > 0 && now - q.Peek() > BehaviorWindow) q.Dequeue();
            while (q.Count > 100) q.Dequeue();
        }
        (copy ? b.Copies : b.Pastes).Enqueue(now);
        var large = meta.SizeChars > LargeVolumeChars || findings.Count > LargeVolumeFindings || meta.FileCount > LargeVolumeFiles;
        return new ClipboardBehavior(b.Copies.Count, b.Pastes.Count, RapidCopyPaste: false, LargeVolume: large);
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
}
