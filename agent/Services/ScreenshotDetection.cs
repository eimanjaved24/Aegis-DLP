using System.Threading.Channels;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// Screenshot detection in the service (Modules 1, 4, 5, 7, 8 -- service half).
//
//   ScreenshotCorrelator          pure: turns a clipboard image plus recent
//                                 shortcut / application signals into
//                                 none / suspected / confirmed.
//   SensitiveScreenClassifier     pure: text -> sensitivity categories,
//                                 reusing ClipboardSensitiveDetector.
//   OcrSensitiveScreenAnalyzer    gate in front of the classifier: reports
//                                 "unavailable" honestly while this build has
//                                 no OCR engine (see ScreenTextExtraction).
//   ScreenshotDetectionService    the orchestrator: policy evaluation, event
//                                 building, clipboard-clear requests and their
//                                 confirmed outcomes, enforcement failures.
//   ScreenshotApplicationMonitor  process starts -> application detection.
//   ScreenshotEventQueue/Uploader encrypted offline queue -> manager.

// ---------------------------------------------------------------------
// Module 5: sensitive screen detection
// ---------------------------------------------------------------------

public static class SensitiveScreenStatus
{
    public const string NotRequested = "not_requested";
    public const string Unavailable = "unavailable";
    public const string Classified = "classified";
    public const string NoneFound = "none_found";
    public const string Failed = "failed";
    public static readonly IReadOnlyList<string> All = new[] { NotRequested, Unavailable, Classified, NoneFound, Failed };
}

public static class SensitiveScreenCategories
{
    public const string Personal = "personal";
    public const string Financial = "financial";
    public const string Credentials = "credentials";
    public const string Confidential = "confidential";
    public static readonly IReadOnlyList<string> All = new[] { Personal, Financial, Credentials, Confidential };
}

// Categories and a confidence only -- never the text, never a masked value.
public sealed record SensitiveScreenResult(string Status, IReadOnlyList<string> Categories, double? Confidence, string? Source, string? Reason)
{
    public static readonly SensitiveScreenResult NotRequested = new(SensitiveScreenStatus.NotRequested, Array.Empty<string>(), null, null, null);
    public static SensitiveScreenResult Unavailable(string reason) => new(SensitiveScreenStatus.Unavailable, Array.Empty<string>(), null, null, reason);
}

public static class SensitiveScreenClassifier
{
    public const string SourceOcr = "ocr";
    public const double KeywordConfidence = 0.6;

    // Detectors that say something about what is on a screen. URL, file and
    // image detectors are clipboard-only notions.
    private static readonly ClipboardDetectionSettings Detection = new(
        ClipboardDetectors.All.Where(d => d is not ClipboardDetectors.SuspiciousUrl and not ClipboardDetectors.SensitiveFile and not ClipboardDetectors.Image)
            .ToHashSet(StringComparer.Ordinal),
        MinConfidence: 0.5);

    public static string? CategoryFor(string clipboardCategory) => clipboardCategory switch
    {
        ClipboardCategories.Identity => SensitiveScreenCategories.Personal,
        ClipboardCategories.Financial => SensitiveScreenCategories.Financial,
        ClipboardCategories.Credentials or ClipboardCategories.Secrets or ClipboardCategories.Authentication => SensitiveScreenCategories.Credentials,
        _ => null,
    };

    // The text is used here and dropped: nothing derived from it leaves
    // this method except category names and a confidence.
    public static SensitiveScreenResult Classify(string? text, IReadOnlyList<string> confidentialKeywords, string source = SourceOcr)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new(SensitiveScreenStatus.NoneFound, Array.Empty<string>(), null, source, null);
        }
        IReadOnlyList<ClipboardFinding> findings;
        try
        {
            findings = ClipboardSensitiveDetector.Detect(text, Detection);
        }
        catch (Exception)
        {
            return new(SensitiveScreenStatus.Failed, Array.Empty<string>(), null, source, "detector_failed");
        }

        var categories = new Dictionary<string, double>(StringComparer.Ordinal);
        foreach (var f in findings)
        {
            if (CategoryFor(f.Category) is { } c)
            {
                categories[c] = Math.Max(categories.GetValueOrDefault(c), f.Confidence);
            }
        }
        foreach (var keyword in confidentialKeywords)
        {
            if (ContainsPhrase(text, keyword))
            {
                categories[SensitiveScreenCategories.Confidential] = Math.Max(categories.GetValueOrDefault(SensitiveScreenCategories.Confidential), KeywordConfidence);
                break;
            }
        }
        if (categories.Count == 0)
        {
            return new(SensitiveScreenStatus.NoneFound, Array.Empty<string>(), null, source, null);
        }
        var ordered = SensitiveScreenCategories.All.Where(categories.ContainsKey).ToList();
        return new(SensitiveScreenStatus.Classified, ordered, Math.Round(categories.Values.Max(), 2), source, null);
    }

    // Whole-word, case-insensitive phrase match.
    internal static bool ContainsPhrase(string text, string phrase)
    {
        if (string.IsNullOrWhiteSpace(phrase)) return false;
        var start = 0;
        while ((start = text.IndexOf(phrase, start, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            var before = start == 0 || !char.IsLetterOrDigit(text[start - 1]);
            var end = start + phrase.Length;
            var after = end >= text.Length || !char.IsLetterOrDigit(text[end]);
            if (before && after) return true;
            start = end;
        }
        return false;
    }
}

public interface ISensitiveScreenAnalyzer
{
    SensitiveScreenResult Analyze(InteractiveSessionInfo session, ScreenshotSettings settings);
}

// Screen content can only be read through OCR of a capture taken inside the
// user's session (the service runs in Session 0 and cannot see the desktop).
// This build has no OCR engine (UnavailableScreenTextExtractor is the only
// IScreenTextExtractor), so the analyzer reports "unavailable" -- it never
// guesses sensitivity from an application name or anything else.
public sealed class OcrSensitiveScreenAnalyzer : ISensitiveScreenAnalyzer
{
    public const string NoOcrEngine = "no_ocr_engine";
    public const string CaptureNotImplemented = "session_capture_not_implemented";

    private readonly IScreenTextExtractor _extractor;

    public OcrSensitiveScreenAnalyzer() : this(new UnavailableScreenTextExtractor()) { }
    public OcrSensitiveScreenAnalyzer(IScreenTextExtractor extractor) => _extractor = extractor;

    public SensitiveScreenResult Analyze(InteractiveSessionInfo session, ScreenshotSettings settings)
    {
        if (!settings.SensitiveScreenDetection)
        {
            return SensitiveScreenResult.NotRequested;
        }
        if (_extractor.UnavailableReason is not null)
        {
            return SensitiveScreenResult.Unavailable(NoOcrEngine);
        }
        // An engine exists but no in-session capture path does (yet).
        return SensitiveScreenResult.Unavailable(CaptureNotImplemented);
    }
}

// ---------------------------------------------------------------------
// Module 1: correlation
// ---------------------------------------------------------------------

public sealed record ShortcutSignal(DateTimeOffset At, string Shortcut, bool Suppressed, bool KeyUpOnly, string CorrelationId);
public sealed record AppSignal(DateTimeOffset At, string AppKey, string Confidence, int ProcessId, bool AlreadyRunning, string CorrelationId);

public sealed record CorrelationResult(
    string? Status, string Confidence, IReadOnlyList<string> Signals, string CorrelationId,
    bool CaptureAfterBlock, ShortcutSignal? Shortcut, string? AppKey);

public static class ScreenshotCorrelator
{
    // A catalogued tool seen this recently in the session is "around".
    public static readonly TimeSpan AppRecency = TimeSpan.FromMinutes(10);

    // In order:
    //  1. The image's clipboard owner is a catalogued capture tool (medium/high
    //     identity)                                    -> confirmed
    //  2. An unsuppressed capture shortcut within the window -> confirmed, high
    //  3. A suppressed shortcut within the window       -> suspected, medium,
    //     and the block evidently did not stop a capture (capture_after_block)
    //  4. Owner matched by process name only            -> suspected, low
    //  5. A catalogued tool launched within the window  -> suspected, medium;
    //     seen within AppRecency                        -> suspected, low
    //  otherwise none: an image is just an image.
    public static CorrelationResult Correlate(
        DateTimeOffset now, TimeSpan window, ScreenshotAppMatch? owner,
        IReadOnlyList<ShortcutSignal> shortcuts, IReadOnlyList<AppSignal> apps)
    {
        var signals = new List<string> { "clipboard_image" };
        var recentShortcut = shortcuts.Where(s => now - s.At <= window && now >= s.At).OrderByDescending(s => s.At).FirstOrDefault();
        var unsuppressed = shortcuts.Where(s => !s.Suppressed && now - s.At <= window && now >= s.At).OrderByDescending(s => s.At).FirstOrDefault();
        var correlationId = recentShortcut?.CorrelationId ?? Guid.NewGuid().ToString();

        if (owner is not null)
        {
            signals.Add($"clipboard_owner:{owner.Entry.Key}");
        }
        if (recentShortcut is not null)
        {
            signals.Add($"shortcut:{recentShortcut.Shortcut}" + (recentShortcut.Suppressed ? ":suppressed" : ""));
        }

        if (owner is not null && ScreenshotConfidence.Rank(owner.Confidence) >= ScreenshotConfidence.Rank(ScreenshotConfidence.Medium))
        {
            return new(ScreenshotDetectionStatus.Confirmed, owner.Confidence, signals, correlationId,
                recentShortcut is { Suppressed: true } && unsuppressed is null, recentShortcut, owner.Entry.Key);
        }
        if (unsuppressed is not null)
        {
            return new(ScreenshotDetectionStatus.Confirmed, ScreenshotConfidence.High, signals, unsuppressed.CorrelationId, false, unsuppressed, owner?.Entry.Key);
        }
        if (recentShortcut is { Suppressed: true })
        {
            return new(ScreenshotDetectionStatus.Suspected, ScreenshotConfidence.Medium, signals, correlationId, true, recentShortcut, owner?.Entry.Key);
        }
        if (owner is not null)
        {
            return new(ScreenshotDetectionStatus.Suspected, ScreenshotConfidence.Low, signals, correlationId, false, null, owner.Entry.Key);
        }
        var launched = apps.Where(a => !a.AlreadyRunning && now - a.At <= window && now >= a.At).OrderByDescending(a => a.At).FirstOrDefault();
        if (launched is not null)
        {
            signals.Add($"application_launch:{launched.AppKey}");
            return new(ScreenshotDetectionStatus.Suspected, ScreenshotConfidence.Medium, signals, launched.CorrelationId, false, null, launched.AppKey);
        }
        var around = apps.Where(a => now - a.At <= AppRecency && now >= a.At).OrderByDescending(a => a.At).FirstOrDefault();
        if (around is not null)
        {
            signals.Add($"application_present:{around.AppKey}");
            return new(ScreenshotDetectionStatus.Suspected, ScreenshotConfidence.Low, signals, around.CorrelationId, false, null, around.AppKey);
        }
        return new(null, ScreenshotConfidence.Low, signals, correlationId, false, null, null);
    }
}

// ---------------------------------------------------------------------
// The orchestrator
// ---------------------------------------------------------------------

public interface IScreenshotEventSink
{
    void Enqueue(ScreenshotEventItem item);
}

public sealed class ScreenshotDetectionService
{
    public static readonly TimeSpan ShortcutRepeatInterval = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan PendingClearTimeout = TimeSpan.FromSeconds(30);
    internal const int MaxSignalsPerSession = 32;

    private readonly ScreenshotPolicyState _policy;
    private readonly IScreenshotEventSink _sink;
    private readonly IExecutableIdentityResolver _resolver;
    private readonly ISensitiveScreenAnalyzer _sensitive;
    private readonly ILogger _logger;
    private readonly Func<DateTimeOffset> _clock;
    private readonly object _lock = new();
    private readonly Dictionary<int, SessionState> _sessions = new();

    private sealed class SessionState
    {
        public readonly List<ShortcutSignal> Shortcuts = new();
        public readonly List<AppSignal> Apps = new();
        public readonly Dictionary<uint, PendingClear> Clears = new();
        public (string Shortcut, bool Suppressed, DateTimeOffset At)? LastShortcut;
        public bool HookFailureReported;
        public bool HelperFailureReported;
    }

    private sealed record PendingClear(DateTimeOffset At, string CorrelationId, string Confidence, ScreenshotPolicyDecision Decision, ScreenshotClipboardImage Image);

    public ScreenshotDetectionService(
        ScreenshotPolicyState policy,
        IScreenshotEventSink sink,
        IExecutableIdentityResolver resolver,
        ISensitiveScreenAnalyzer sensitive,
        ILogger<ScreenshotDetectionService> logger,
        Func<DateTimeOffset>? clock = null,
        EndpointDlp.Agent.Services.Enforcement.IEnforcementEngine? enforcement = null)
    {
        EnforcementEngine = enforcement;
        _policy = policy;
        _sink = sink;
        _resolver = resolver;
        _sensitive = sensitive;
        _logger = logger;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    // Central Enforcement Engine: the helper suppresses shortcuts and clears
    // clipboard images in the user's session; the outcomes it reported are
    // recorded there, never re-executed by the service.
    internal EndpointDlp.Agent.Services.Enforcement.IEnforcementEngine? EnforcementEngine { get; set; }

    private void RecordEnforcement(InteractiveSessionInfo session, string targetType, string targetId, string? policyId, string reason,
        DateTimeOffset at, EndpointDlp.Agent.Services.Enforcement.AdapterOutcome outcome)
    {
        if (EnforcementEngine is null) return;
        try
        {
            EnforcementEngine.RecordModuleOutcome(new EndpointDlp.Agent.Services.Enforcement.EnforcementRequest
            {
                RequestId = Guid.NewGuid().ToString(),
                Origin = EndpointDlp.Agent.Services.Enforcement.EnforcementOrigins.ModuleReported,
                SourceModule = "screenshot",
                Action = EndpointDlp.Agent.Services.Enforcement.EnforcementActions.Block,
                TargetType = targetType,
                TargetId = $"session:{session.SessionId}|{targetId}",
                Policy = new EndpointDlp.Agent.Services.Enforcement.EnforcementPolicyRef(PolicyId: policyId, ReasonCode: reason),
                ReasonCode = reason,
                RequestedAt = at,
            }, outcome, adapterName: "session-helper-screenshot");
        }
        catch (Exception)
        {
        }
    }

    private SessionState State(int sessionId)
    {
        if (!_sessions.TryGetValue(sessionId, out var s))
        {
            _sessions[sessionId] = s = new SessionState();
        }
        return s;
    }

    private static void Prune(SessionState s, DateTimeOffset now, TimeSpan window)
    {
        var keep = TimeSpan.FromTicks(Math.Max(window.Ticks, ScreenshotCorrelator.AppRecency.Ticks));
        s.Shortcuts.RemoveAll(x => now - x.At > window + TimeSpan.FromSeconds(1));
        s.Apps.RemoveAll(x => now - x.At > keep);
        foreach (var seq in s.Clears.Where(kv => now - kv.Value.At > PendingClearTimeout).Select(kv => kv.Key).ToList())
        {
            s.Clears.Remove(seq);
        }
        if (s.Shortcuts.Count > MaxSignalsPerSession) s.Shortcuts.RemoveRange(0, s.Shortcuts.Count - MaxSignalsPerSession);
        if (s.Apps.Count > MaxSignalsPerSession) s.Apps.RemoveRange(0, s.Apps.Count - MaxSignalsPerSession);
    }

    internal static Func<ExecutableIdentity, bool> NeedsDeep(ScreenshotPolicySnapshot policy)
    {
        var deepRules = policy.Settings.AllowedApplications.Concat(policy.Settings.BlockedApplications)
            .Any(r => r.Kind is ScreenshotAppRule.Sha256 or ScreenshotAppRule.Signer);
        return id => deepRules || ScreenshotAppCatalogue.IsCandidate(id);
    }

    // --- keyboard -------------------------------------------------------------------

    public void OnShortcut(InteractiveSessionInfo session, ScreenshotShortcutObserved m)
    {
        var policy = _policy.Current;
        var now = _clock();
        var decision = ScreenshotPolicyEvaluator.Evaluate(policy, new ScreenshotDetectionContext(
            ScreenshotDetectionKind.Shortcut, session.UserName, Shortcut: m.Shortcut, ShortcutSuppressed: m.Suppressed));
        if (!decision.Recorded)
        {
            return;
        }

        string correlationId;
        lock (_lock)
        {
            var s = State(session.SessionId);
            Prune(s, now, TimeSpan.FromSeconds(policy.Settings.CorrelationWindowSeconds));
            if (s.LastShortcut is { } last && last.Shortcut == m.Shortcut && last.Suppressed == m.Suppressed && now - last.At < ShortcutRepeatInterval)
            {
                return; // a repeat, not a new capture attempt
            }
            s.LastShortcut = (m.Shortcut, m.Suppressed, now);
            correlationId = Guid.NewGuid().ToString();
            s.Shortcuts.Add(new ShortcutSignal(now, m.Shortcut, m.Suppressed, m.KeyUpOnly, correlationId));
        }

        var signals = new List<string> { $"shortcut:{m.Shortcut}" };
        if (m.Injected) signals.Add("input_injected");
        var blockWanted = decision.EnforcementAction == ScreenshotEnforcementActions.SuppressShortcut;

        string enforcementStatus = ScreenshotEnforcementStatus.NotRequested;
        string? failure = null;
        if (m.Suppressed)
        {
            // The keystroke was swallowed. Whether the shell captured anyway
            // cannot be known; a later image in the window says it did.
            enforcementStatus = ScreenshotEnforcementStatus.Unverified;
        }
        else if (blockWanted)
        {
            enforcementStatus = ScreenshotEnforcementStatus.Failed;
            failure = m.KeyUpOnly ? ScreenshotFailureReasons.KeyUpOnly : ScreenshotFailureReasons.HookNotInstalled;
        }

        var item = NewEvent(m.Suppressed ? ScreenshotEventTypes.ShortcutBlocked : ScreenshotEventTypes.ShortcutDetected, session, now,
            ScreenshotDetectionSources.Keyboard, ScreenshotDetectionStatus.Observed, ScreenshotConfidence.High, correlationId, signals, policy,
            decision, blockWanted || m.Suppressed ? ScreenshotEnforcementActions.SuppressShortcut : ScreenshotEnforcementActions.None,
            enforcementStatus, failure) with
        {
            Shortcut = m.Shortcut,
            InputInjected = m.Injected,
            ForegroundProcess = m.ForegroundProcess,
        };
        Emit(item);
        if (failure is not null)
        {
            EmitFailure(session, now, policy, correlationId, failure, ScreenshotEnforcementActions.SuppressShortcut, signals, m.Shortcut);
        }
        if (m.Suppressed || blockWanted)
        {
            RecordEnforcement(session, EndpointDlp.Agent.Services.Enforcement.EnforcementTargetTypes.ScreenshotShortcut, "shortcut:" + m.Shortcut, item.PolicyId, "suppress_shortcut", now,
                m.Suppressed
                    // The keystroke was swallowed; whether a capture happened anyway cannot be read back.
                    ? EndpointDlp.Agent.Services.Enforcement.AdapterOutcome.Success("shortcut_suppressed", "the capture shortcut was suppressed in the session", verified: false)
                    : EndpointDlp.Agent.Services.Enforcement.AdapterOutcome.Fail(failure ?? "not_suppressed", "blocking applied but the shortcut was not suppressed", attempted: false));
        }
    }

    // --- clipboard ------------------------------------------------------------------

    public async Task OnClipboardImageAsync(InteractiveSessionInfo session, ScreenshotClipboardImage m, ISessionHelperChannel channel, CancellationToken ct)
    {
        var policy = _policy.Current;
        var now = _clock();
        var imageDecision = ScreenshotPolicyEvaluator.Evaluate(policy, new ScreenshotDetectionContext(ScreenshotDetectionKind.ClipboardImage, session.UserName));
        if (!imageDecision.Recorded)
        {
            return;
        }

        ExecutableIdentity? owner = null;
        try
        {
            owner = m.OwnerProcessId > 0 ? _resolver.Resolve((int)m.OwnerProcessId, m.OwnerProcess, NeedsDeep(policy)) : null;
        }
        catch (Exception ex)
        {
            _logger.LogDebug("[SCREENSHOT] Owner identity lookup failed ({Error}).", ex.GetType().Name);
        }
        var ownerMatch = owner is null ? null : ScreenshotAppMatcher.Match(owner);
        var window = TimeSpan.FromSeconds(policy.Settings.CorrelationWindowSeconds);

        CorrelationResult result;
        lock (_lock)
        {
            var s = State(session.SessionId);
            Prune(s, now, window);
            result = ScreenshotCorrelator.Correlate(now, window, ownerMatch, s.Shortcuts.ToList(), s.Apps.ToList());
        }

        Emit(WithImage(NewEvent(ScreenshotEventTypes.ClipboardImageDetected, session, now, ScreenshotDetectionSources.Clipboard,
            ScreenshotDetectionStatus.Observed, ScreenshotConfidence.Low, result.CorrelationId, new List<string> { "clipboard_image" }, policy,
            imageDecision, ScreenshotEnforcementActions.None, ScreenshotEnforcementStatus.NotRequested, null), m));

        if (result.Status is null)
        {
            return; // an image is just an image
        }

        var shot = ScreenshotPolicyEvaluator.Evaluate(policy, new ScreenshotDetectionContext(
            ScreenshotDetectionKind.Screenshot, session.UserName, Identity: owner, CatalogueKey: ownerMatch?.Entry.Key,
            Confidence: result.Confidence, HasScreenshotEvidence: true));
        if (!shot.Recorded)
        {
            return;
        }
        var clear = shot.EnforcementAction == ScreenshotEnforcementActions.ClearClipboardImage;
        SensitiveScreenResult sensitive;
        try
        {
            sensitive = _sensitive.Analyze(session, policy.Settings);
        }
        catch (Exception)
        {
            sensitive = new SensitiveScreenResult(SensitiveScreenStatus.Failed, Array.Empty<string>(), null, null, "analyzer_failed");
        }

        var item = WithImage(NewEvent(
            result.Status == ScreenshotDetectionStatus.Confirmed ? ScreenshotEventTypes.ScreenshotDetected : ScreenshotEventTypes.ScreenshotSuspected,
            session, now, ScreenshotDetectionSources.Correlation, result.Status, result.Confidence, result.CorrelationId, result.Signals.ToList(),
            policy, shot, clear ? ScreenshotEnforcementActions.ClearClipboardImage : ScreenshotEnforcementActions.None,
            clear ? ScreenshotEnforcementStatus.Unverified : ScreenshotEnforcementStatus.NotRequested, null), m) with
        {
            Shortcut = result.Shortcut?.Shortcut,
            SensitiveStatus = sensitive.Status,
            SensitiveCategories = sensitive.Categories.Count > 0 ? sensitive.Categories.ToList() : null,
            SensitiveConfidence = sensitive.Confidence,
            SensitiveSource = sensitive.Source,
        };
        if (owner is not null && ownerMatch is not null)
        {
            item = WithIdentity(item, owner, ownerMatch.Entry, ownerMatch.Basis);
        }
        else if (result.AppKey is not null && ScreenshotAppCatalogue.ByKey.TryGetValue(result.AppKey, out var entry))
        {
            item = item with { AppKey = entry.Key, AppName = entry.DisplayName };
        }
        Emit(item);

        if (result.CaptureAfterBlock)
        {
            EmitFailure(session, now, policy, result.CorrelationId, ScreenshotFailureReasons.CaptureAfterBlock,
                ScreenshotEnforcementActions.SuppressShortcut, result.Signals.ToList(), result.Shortcut?.Shortcut);
        }

        if (clear)
        {
            lock (_lock)
            {
                State(session.SessionId).Clears[m.Sequence] = new PendingClear(now, result.CorrelationId, result.Confidence, shot, m);
            }
            try
            {
                await channel.SendAsync(new ScreenshotClipboardAction(m.Sequence), ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                lock (_lock)
                {
                    State(session.SessionId).Clears.Remove(m.Sequence);
                }
                EmitFailure(session, now, policy, result.CorrelationId, ScreenshotFailureReasons.HelperUnavailable,
                    ScreenshotEnforcementActions.ClearClipboardImage, result.Signals.ToList(), result.Shortcut?.Shortcut);
            }
        }
    }

    public void OnClipboardCleared(InteractiveSessionInfo session, ScreenshotClipboardCleared m)
    {
        var policy = _policy.Current;
        var now = _clock();
        PendingClear? pending;
        lock (_lock)
        {
            var s = State(session.SessionId);
            s.Clears.Remove(m.Sequence, out pending);
        }
        if (pending is null)
        {
            // Not something this service asked for (or asked too long ago).
            _logger.LogWarning("[SCREENSHOT] Session {Session}: unexpected clipboard-clear result ignored.", session.SessionId);
            return;
        }
        var signals = new List<string> { "clipboard_image" };
        RecordEnforcement(session, EndpointDlp.Agent.Services.Enforcement.EnforcementTargetTypes.ScreenshotClipboard, "clipboard_seq:" + m.Sequence, policy.PolicyId, "clear_clipboard_image", now,
            m.Cleared
                // The helper read the clipboard back: sequence changed and no image remains.
                ? EndpointDlp.Agent.Services.Enforcement.AdapterOutcome.Success("clipboard_image_cleared", "the screenshot image was removed from the clipboard", verified: true)
                : EndpointDlp.Agent.Services.Enforcement.AdapterOutcome.Fail(m.FailureReason ?? ScreenshotFailureReasons.ClearNotConfirmed, "the screenshot image could not be removed from the clipboard", attempted: true));
        if (m.Cleared)
        {
            Emit(WithImage(NewEvent(ScreenshotEventTypes.ClipboardImageCleared, session, now, ScreenshotDetectionSources.Enforcement,
                ScreenshotDetectionStatus.Observed, pending.Confidence, pending.CorrelationId, signals, policy, pending.Decision,
                ScreenshotEnforcementActions.ClearClipboardImage, ScreenshotEnforcementStatus.Confirmed, null), pending.Image));
        }
        else
        {
            EmitFailure(session, now, policy, pending.CorrelationId, m.FailureReason ?? ScreenshotFailureReasons.ClearNotConfirmed,
                ScreenshotEnforcementActions.ClearClipboardImage, signals, null, pending.Image);
        }
    }

    // --- applications ---------------------------------------------------------------

    public void OnApplicationStarted(ProcessStart start, string? userName)
    {
        var policy = _policy.Current;
        if (!policy.Active || !policy.Settings.MonitorApplications || start.SessionId <= 0)
        {
            return;
        }
        ExecutableIdentity? identity;
        try
        {
            identity = _resolver.Resolve(start.ProcessId, start.ProcessName, NeedsDeep(policy));
        }
        catch (Exception)
        {
            return;
        }
        if (identity is null)
        {
            return;
        }
        var match = ScreenshotAppMatcher.Match(identity);
        var decision = ScreenshotPolicyEvaluator.Evaluate(policy, new ScreenshotDetectionContext(
            ScreenshotDetectionKind.Application, userName, Identity: identity, CatalogueKey: match?.Entry.Key));
        if (!decision.Recorded)
        {
            return;
        }

        var now = _clock();
        var confidence = match?.Confidence
            ?? (decision.MatchedRule?.StartsWith(ScreenshotAppRule.Sha256 + ":", StringComparison.Ordinal) == true ? ScreenshotConfidence.High : ScreenshotConfidence.Medium);
        var correlationId = Guid.NewGuid().ToString();
        if (match is not null)
        {
            lock (_lock)
            {
                var s = State(start.SessionId);
                Prune(s, now, TimeSpan.FromSeconds(policy.Settings.CorrelationWindowSeconds));
                s.Apps.Add(new AppSignal(now, match.Entry.Key, match.Confidence, start.ProcessId, start.AlreadyRunning, correlationId));
            }
        }

        var terminate = decision.EnforcementAction == ScreenshotEnforcementActions.TerminateApplication;
        var signals = new List<string> { start.AlreadyRunning ? "application_present" : "application_launch" };
        if (decision.MatchedRule is not null) signals.Add($"rule:{decision.MatchedRule}");
        var session = new InteractiveSessionInfo(start.SessionId, userName);
        var item = NewEvent(ScreenshotEventTypes.ApplicationDetected, session, now, ScreenshotDetectionSources.Process,
            ScreenshotDetectionStatus.Observed, confidence, correlationId, signals, policy, decision,
            terminate ? ScreenshotEnforcementActions.TerminateApplication : ScreenshotEnforcementActions.None,
            // v1 never terminates an application: a block is reported as unsupported, not as done.
            terminate ? ScreenshotEnforcementStatus.Unsupported : ScreenshotEnforcementStatus.NotRequested,
            terminate ? ScreenshotFailureReasons.TerminationNotSupported : null) with
        {
            AlreadyRunning = start.AlreadyRunning,
        };
        Emit(WithIdentity(item, identity, match?.Entry, match?.Basis ?? (decision.MatchedRule is null ? null : "policy_rule")));
    }

    // --- helper health --------------------------------------------------------------

    private static bool EnforcementConfigured(ScreenshotPolicySnapshot p) =>
        p.BlockPolicy && (p.Settings.BlockShortcuts.Count > 0 || p.Settings.ClipboardImageAction == ScreenshotClipboardActions.Clear);

    public void OnHelperStatus(InteractiveSessionInfo session, HelperStatus status)
    {
        var policy = _policy.Current;
        bool report = false;
        lock (_lock)
        {
            var s = State(session.SessionId);
            if (status.ScreenshotHookInstalled == true)
            {
                s.HookFailureReported = false;
                s.HelperFailureReported = false;
            }
            else if (status.ScreenshotHookInstalled == false && policy.BlockPolicy && policy.Settings.BlockShortcuts.Count > 0 && !s.HookFailureReported)
            {
                s.HookFailureReported = report = true;
            }
            if (status.ScreenshotClipboardWatching == true && policy.Settings.BlockShortcuts.Count == 0)
            {
                s.HelperFailureReported = false;
            }
        }
        if (report)
        {
            EmitFailure(session, _clock(), policy, Guid.NewGuid().ToString(), ScreenshotFailureReasons.HookNotInstalled,
                ScreenshotEnforcementActions.SuppressShortcut, new List<string> { "helper_status" }, null);
        }
    }

    // A helper ended unexpectedly: until a replacement reports in, nothing
    // in that session is suppressed or cleared. Reported once per outage.
    public void OnHelperFailed(InteractiveSessionInfo session)
    {
        var policy = _policy.Current;
        if (!EnforcementConfigured(policy) || policy.Settings.IsExcluded(session.UserName))
        {
            return;
        }
        lock (_lock)
        {
            var s = State(session.SessionId);
            if (s.HelperFailureReported) return;
            s.HelperFailureReported = true;
        }
        EmitFailure(session, _clock(), policy, Guid.NewGuid().ToString(), ScreenshotFailureReasons.HelperUnavailable,
            policy.Settings.BlockShortcuts.Count > 0 ? ScreenshotEnforcementActions.SuppressShortcut : ScreenshotEnforcementActions.ClearClipboardImage,
            new List<string> { "helper_exit" }, null);
    }

    public void OnDisconnected(InteractiveSessionInfo session)
    {
        lock (_lock)
        {
            if (_sessions.TryGetValue(session.SessionId, out var s))
            {
                s.Shortcuts.Clear();
                s.Clears.Clear();
                s.LastShortcut = null;
            }
        }
    }

    // --- event building --------------------------------------------------------------

    private void EmitFailure(InteractiveSessionInfo session, DateTimeOffset now, ScreenshotPolicySnapshot policy, string correlationId,
        string reason, string action, List<string> signals, string? shortcut, ScreenshotClipboardImage? image = null)
    {
        var decision = ScreenshotPolicyEvaluator.Evaluate(policy, new ScreenshotDetectionContext(ScreenshotDetectionKind.EnforcementFailure, session.UserName));
        if (!decision.Recorded)
        {
            return;
        }
        var item = NewEvent(ScreenshotEventTypes.EnforcementFailed, session, now, ScreenshotDetectionSources.Enforcement,
            ScreenshotDetectionStatus.Observed, ScreenshotConfidence.High, correlationId, signals, policy, decision, action,
            ScreenshotEnforcementStatus.Failed, reason) with { Shortcut = shortcut };
        Emit(image is null ? item : WithImage(item, image));
    }

    private static ScreenshotEventItem NewEvent(string type, InteractiveSessionInfo session, DateTimeOffset at, string source, string status,
        string confidence, string correlationId, List<string> signals, ScreenshotPolicySnapshot policy, ScreenshotPolicyDecision decision,
        string action, string enforcementStatus, string? failure) => new()
    {
        EventId = Guid.NewGuid().ToString(),
        EventType = type,
        OccurredAt = at.UtcDateTime.ToString("O"),
        SessionId = session.SessionId,
        UserName = Trim(session.UserName, 256),
        DetectionSource = source,
        DetectionStatus = status,
        Confidence = confidence,
        CorrelationId = correlationId,
        Signals = signals.Distinct(StringComparer.Ordinal).Take(16).Select(x => Trim(x, 80)!).ToList(),
        CorrelationWindowSeconds = policy.Settings.CorrelationWindowSeconds,
        PolicyId = decision.PolicyId,
        PolicyType = decision.PolicyType,
        PolicyHash = Trim(decision.ResolvedHash, 128),
        Decision = decision.Decision!,
        DecisionReason = decision.Reason,
        EnforcementMode = decision.EnforcementMode,
        EnforcementAction = action,
        EnforcementStatus = enforcementStatus,
        FailureReason = failure,
        Alert = decision.Alert || type == ScreenshotEventTypes.EnforcementFailed,
    };

    private static ScreenshotEventItem WithImage(ScreenshotEventItem e, ScreenshotClipboardImage m) => e with
    {
        ImageFormat = m.Format,
        ImageWidth = m.Width,
        ImageHeight = m.Height,
        ImageBitsPerPixel = m.BitsPerPixel,
        ClipboardOwnerProcess = Trim(m.OwnerProcess, 260),
    };

    private static ScreenshotEventItem WithIdentity(ScreenshotEventItem e, ExecutableIdentity id, ScreenshotAppEntry? entry, string? basis) => e with
    {
        AppKey = entry?.Key ?? (basis is null ? null : "custom"),
        AppName = entry?.DisplayName,
        AppMatchBasis = basis,
        ProcessName = Trim(id.ProcessName, 260),
        OriginalFilename = Trim(id.OriginalFilename, 128),
        ProductName = Trim(id.ProductName, 128),
        CompanyName = Trim(id.CompanyName, 128),
        FileVersion = Trim(id.FileVersion, 64),
        Sha256 = id.Sha256,
        SignatureStatus = id.SignatureStatus,
        Signer = Trim(id.Signer, 128),
    };

    private static string? Trim(string? s, int max) => s is null ? null : s.Length <= max ? s : s[..max];

    private void Emit(ScreenshotEventItem item)
    {
        try
        {
            _sink.Enqueue(item);
        }
        catch (Exception ex)
        {
            // Never content in the log: the event type and the error type only.
            _logger.LogWarning("[SCREENSHOT] Could not queue a {Type} event ({Error}).", item.EventType, ex.GetType().Name);
        }
    }
}

// ---------------------------------------------------------------------
// Process starts -> application detection
// ---------------------------------------------------------------------

public sealed class ScreenshotApplicationMonitor : BackgroundService
{
    private readonly ScreenshotPolicyState _policy;
    private readonly IProcessStartSource _source;
    private readonly ScreenshotDetectionService _detection;
    private readonly IInteractiveSessionSource _sessions;
    private readonly ILogger<ScreenshotApplicationMonitor> _logger;
    private readonly Channel<ProcessStart> _starts = Channel.CreateBounded<ProcessStart>(
        new BoundedChannelOptions(256) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
    private bool _running;
    private string? _lastError;

    public ScreenshotApplicationMonitor(ScreenshotPolicyState policy, IProcessStartSource source, ScreenshotDetectionService detection,
        IInteractiveSessionSource sessions, ILogger<ScreenshotApplicationMonitor> logger)
    {
        _policy = policy;
        _source = source;
        _detection = detection;
        _sessions = sessions;
        _logger = logger;
    }

    internal bool Running => _running;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var consumer = Task.Run(() => ConsumeAsync(stoppingToken), stoppingToken);
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                Reconcile();
                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            _source.Stop();
            _running = false;
            _starts.Writer.TryComplete();
        }
        try
        {
            await consumer;
        }
        catch (OperationCanceledException)
        {
        }
    }

    internal void Reconcile()
    {
        var p = _policy.Current;
        var wanted = p.Active && p.Settings.MonitorApplications;
        if (wanted && !_running)
        {
            if (_source.TryStart(s => _starts.Writer.TryWrite(s), out var error))
            {
                _running = true;
                _lastError = null;
                _logger.LogInformation("[SCREENSHOT] Application monitoring started.");
                try
                {
                    foreach (var s in _source.Snapshot())
                    {
                        _starts.Writer.TryWrite(s);
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning("[SCREENSHOT] Could not list running processes ({Error}).", ex.GetType().Name);
                }
            }
            else if (error != _lastError)
            {
                _lastError = error;
                _logger.LogWarning("[SCREENSHOT] Application monitoring is NOT active: {Error}", error);
            }
        }
        else if (!wanted && _running)
        {
            _source.Stop();
            _running = false;
            _logger.LogInformation("[SCREENSHOT] Application monitoring stopped (no screenshot policy needs it).");
        }
    }

    private async Task ConsumeAsync(CancellationToken ct)
    {
        await foreach (var start in _starts.Reader.ReadAllAsync(ct))
        {
            if (start.SessionId <= 0) continue;
            try
            {
                var user = _sessions.GetActiveSessions().FirstOrDefault(s => s.SessionId == start.SessionId)?.UserName;
                _detection.OnApplicationStarted(start, user);
            }
            catch (Exception ex)
            {
                _logger.LogDebug("[SCREENSHOT] Process start handling failed ({Error}).", ex.GetType().Name);
            }
        }
    }
}

// ---------------------------------------------------------------------
// Queue, uploader, helper message routing
// ---------------------------------------------------------------------

public sealed class ScreenshotEventQueue : EncryptedEventQueue<ScreenshotEventItem>, IScreenshotEventSink
{
    public const string FileName = "screenshot-events-queue.jsonl";
    public ScreenshotEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null)
        : base(FileName, configDir, secureFileStore) { }
}

// Drains ScreenshotEventQueue to POST /api/agents/screenshot-events: peek,
// upload, remove only what the manager accepted; on failure everything stays
// queued (encrypted) for the next attempt. event_id makes a re-sent batch
// idempotent on the manager.
public sealed class ScreenshotEventUploader : BackgroundService
{
    private const int MaxEventsPerBatch = 200;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly ScreenshotEventQueue _queue;
    private readonly IOptionsMonitor<AgentOptions> _options;
    private readonly ILogger<ScreenshotEventUploader> _logger;

    public ScreenshotEventUploader(ManagerApiClient api, ConfigStore configStore, ScreenshotEventQueue queue,
        IOptionsMonitor<AgentOptions> options, ILogger<ScreenshotEventUploader> logger)
    {
        _api = api;
        _configStore = configStore;
        _queue = queue;
        _options = options;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await FlushOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[SCREENSHOT] Upload cycle failed ({Error}); events stay queued.", ex.GetType().Name);
            }
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(5, _options.CurrentValue.ScreenshotEventFlushIntervalSeconds)), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    internal async Task FlushOnceAsync(CancellationToken ct)
    {
        if (_queue.Count() == 0) return;
        var identity = _configStore.Load();
        if (identity is null) return;
        var batch = TextFindingUploadBatcher.TakeBatch(_queue.PeekBatch(MaxEventsPerBatch));
        if (batch.Count == 0) return;
        try
        {
            var response = await _api.UploadScreenshotEventsAsync(identity.ApiToken, new ScreenshotEventBatchRequest(batch), ct);
            _queue.RemoveFlushed(batch.Count);
            _logger.LogInformation("[SCREENSHOT] Uploaded {Sent} screenshot event(s) ({Accepted} accepted, {Remaining} still queued).",
                batch.Count, response.Inserted, _queue.Count());
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning("[SCREENSHOT] Upload failed ({Error}); {Remaining} event(s) stay queued for the next attempt.",
                ex.GetType().Name, _queue.Count());
        }
    }
}

// The one ISessionHelperMessageHandler the helper connections use: clipboard
// and screen-text messages go to clipboard security, screenshot messages to
// screenshot security. Both see status and disconnects.
public sealed class SessionHelperMessageRouter : ISessionHelperMessageHandler
{
    private readonly ISessionHelperMessageHandler _clipboard;
    private readonly ScreenshotDetectionService _screenshots;
    private readonly UserActivityMonitor? _userActivity;
    private readonly PhishingUrlDetector? _phishing;
    private readonly BrowserUploadDetector? _uploads;
    private readonly WebcamDetectionService? _webcam;

    public SessionHelperMessageRouter(ISessionHelperMessageHandler clipboard, ScreenshotDetectionService screenshots, UserActivityMonitor? userActivity = null,
        PhishingUrlDetector? phishing = null, BrowserUploadDetector? uploads = null,
        WebcamDetectionService? webcam = null)
    {
        _webcam = webcam;
        _phishing = phishing;
        _uploads = uploads;
        _clipboard = clipboard;
        _screenshots = screenshots;
        _userActivity = userActivity;
    }

    public void OnUserActivitySample(InteractiveSessionInfo session, UserActivitySample message) =>
        _userActivity?.OnSample(session, message);

    public void OnBrowserAddress(InteractiveSessionInfo session, BrowserAddressObserved message) =>
        _phishing?.OnHelperAddress(session, message);

    public void OnBrowserFiles(InteractiveSessionInfo session, BrowserFilesSelected message) =>
        _uploads?.OnHelperFiles(session, message);

    public Task OnClipboardChangedAsync(InteractiveSessionInfo session, ClipboardChanged message, ISessionHelperChannel channel, CancellationToken ct) =>
        _clipboard.OnClipboardChangedAsync(session, message, channel, ct);

    public Task OnPasteAttemptedAsync(InteractiveSessionInfo session, PasteAttempted message, CancellationToken ct) =>
        _clipboard.OnPasteAttemptedAsync(session, message, ct);

    public Task OnScreenTextAsync(InteractiveSessionInfo session, ScreenTextCaptured message, CancellationToken ct) =>
        _clipboard.OnScreenTextAsync(session, message, ct);

    public void OnStatus(InteractiveSessionInfo session, HelperStatus message)
    {
        _clipboard.OnStatus(session, message);
        _screenshots.OnHelperStatus(session, message);
    }

    public void OnDisconnected(InteractiveSessionInfo session)
    {
        _clipboard.OnDisconnected(session);
        _screenshots.OnDisconnected(session);
        _userActivity?.OnHelperDisconnected(session);
        _webcam?.OnHelperDisconnected(session);
    }

    public void OnWebcamReport(InteractiveSessionInfo session, WebcamReport message) => _webcam?.OnReport(session, message);

    public Task OnScreenshotShortcutAsync(InteractiveSessionInfo session, ScreenshotShortcutObserved message, CancellationToken ct)
    {
        _screenshots.OnShortcut(session, message);
        return Task.CompletedTask;
    }

    public Task OnScreenshotClipboardImageAsync(InteractiveSessionInfo session, ScreenshotClipboardImage message, ISessionHelperChannel channel, CancellationToken ct) =>
        _screenshots.OnClipboardImageAsync(session, message, channel, ct);

    public Task OnScreenshotClipboardClearedAsync(InteractiveSessionInfo session, ScreenshotClipboardCleared message, CancellationToken ct)
    {
        _screenshots.OnClipboardCleared(session, message);
        return Task.CompletedTask;
    }
}
