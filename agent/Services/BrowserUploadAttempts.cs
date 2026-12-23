using System.Security.Cryptography;
using System.Text;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Browser upload security, Phase 2: deciding an upload ATTEMPT reported by
// the managed browser extension, and turning what then happened into events.
//
// The extension withholds the selected files from the page while it waits
// (see browser-extension/content.js); this code decides, and records. It
// never trusts the extension for anything that matters:
//   * file paths come from the native host's own file-dialog observation,
//     and are only used if the file on disk has the name, size and
//     last-modified time the browser reported, and the browser's user can
//     read it (checked by impersonating the pipe client);
//   * a browser-supplied SHA-256 is only compared with the agent's own
//     hash -- equal means the agent analyzed the same bytes; different
//     means the file changed after selection and the analysis is stale;
//   * the decision is the agent's own; the extension gets an HMAC token
//     for it, and an outcome ("withheld", "released"...) only counts as
//     verified when it carries that token. A "withheld" without it is
//     recorded as unverified, never as blocked;
//   * a page can't reach any of this: content scripts talk to the
//     extension's service worker only (no externally_connectable), and the
//     agent answers only the native host over an ACL'd pipe.

public static class BrowserUploadStates
{
    public const string FileSelected = "file_selected";
    public const string AttemptObserved = "upload_attempt_observed";
    public const string DecisionRequested = "decision_requested";
    public const string DecisionReturned = "decision_returned";
    public const string AllowedToProceed = "upload_allowed_to_proceed";
    public const string Blocked = "upload_blocked";
    public const string OutcomeUnknown = "upload_outcome_unknown";
    public const string Completed = "upload_completed"; // reserved: no Phase 2 mechanism produces it
    public const string DecisionTimeout = "decision_timeout";
    public const string EnforcementUnavailable = "enforcement_unavailable";
    public const string EnforcementFailed = "enforcement_failed";

    // Valid transitions. upload_completed has none into it: there is no
    // reliable completion signal (see docs/browser-upload-security.md).
    public static readonly IReadOnlyDictionary<string, string[]> Transitions = new Dictionary<string, string[]>
    {
        [FileSelected] = new[] { AttemptObserved },
        [AttemptObserved] = new[] { DecisionRequested, DecisionTimeout, EnforcementUnavailable },
        [DecisionRequested] = new[] { DecisionReturned, DecisionTimeout, OutcomeUnknown },
        [DecisionReturned] = new[] { AllowedToProceed, Blocked, EnforcementFailed, DecisionTimeout, OutcomeUnknown },
        [DecisionTimeout] = new[] { AllowedToProceed, Blocked },
        [EnforcementUnavailable] = new[] { AllowedToProceed, Blocked },
        [AllowedToProceed] = new[] { OutcomeUnknown },
        [Blocked] = Array.Empty<string>(),
        [OutcomeUnknown] = Array.Empty<string>(),
        [EnforcementFailed] = Array.Empty<string>(),
        [Completed] = Array.Empty<string>(),
    };

    public static readonly IReadOnlyList<string> Terminal = new[] { Blocked, OutcomeUnknown, EnforcementFailed };

    public static bool IsValidHistory(IReadOnlyList<string> states)
    {
        if (states.Count == 0 || states[0] is not (FileSelected or AttemptObserved)) return false;
        for (var i = 1; i < states.Count; i++)
        {
            if (!Transitions.TryGetValue(states[i - 1], out var next) || !next.Contains(states[i])) return false;
        }
        return Terminal.Contains(states[^1]);
    }
}

public static class BrowserUploadPhase2Enforcement
{
    public const string Blocked = "blocked";                    // withheld from the page, verified by token
    public const string Allowed = "allowed";
    public const string MonitorOnly = "monitor_only";           // policy in monitor mode: released
    public const string NotEnforced = "not_enforced";           // no policy, or enforcement off: released
    public const string WarnedNotified = "warned_notified";
    public const string WarnedProceeded = "warned_proceeded";
    public const string WarnedCancelled = "warned_cancelled";
    public const string FallbackBlocked = "fallback_blocked";   // fail_closed, no decision
    public const string FallbackAllowed = "fallback_allowed";   // fail_open, no decision
    public const string EnforcementFailed = "enforcement_failed";
    public const string OutcomeNotReported = "outcome_not_reported";
    public const string OutcomeUnverified = "outcome_unverified";
    public const string Superseded = "superseded";

    public static readonly IReadOnlyList<string> All = new[]
    {
        Blocked, Allowed, MonitorOnly, NotEnforced, WarnedNotified, WarnedProceeded, WarnedCancelled, FallbackBlocked, FallbackAllowed,
        EnforcementFailed, OutcomeNotReported, OutcomeUnverified, Superseded,
    };
}

public sealed record BrowserUploadFileVerdict(
    BxFile File,
    string? Path,
    string Identity,
    bool InScope,
    BrowserUploadFileAnalysis Analysis,
    BrowserUploadDecision Decision,
    BrowserUploadRisk Risk);

public sealed record BrowserUploadAttemptDecision(
    BxEvaluate Evaluate,
    BrowserUploadPolicySnapshot Snapshot,
    BrowserUploadDestinationInfo Destination,
    string? TopHost,
    IReadOnlyList<BrowserUploadFileVerdict> Files,
    string Decision,
    string EffectiveAction,
    DateTime DecidedAt,
    DateTime ExpiresAt,
    BxDecision? Message); // null for a fallback: no decision was issued

public sealed class BrowserUploadDecisionEngine
{
    public static readonly TimeSpan DecisionValidity = TimeSpan.FromSeconds(60);
    private const long MtimeToleranceMs = 2000;

    private readonly BrowserUploadFileAnalyzer _analyzer;
    private readonly byte[] _key;
    private readonly Func<DateTime> _now;

    // key: per-process random secret; decisions issued before an agent
    // restart can't be verified afterwards (recorded as unverified).
    public BrowserUploadDecisionEngine(BrowserUploadFileAnalyzer analyzer, byte[]? key = null, Func<DateTime>? now = null)
    {
        _analyzer = analyzer;
        _key = key ?? RandomNumberGenerator.GetBytes(32);
        _now = now ?? (() => DateTime.UtcNow);
    }

    // userCanRead: whether the browser's user (the pipe client) may read the
    // path -- the agent runs as SYSTEM and must not analyze files on behalf
    // of a user who can't open them.
    public BrowserUploadAttemptDecision Decide(BxEvaluate ev, BrowserUploadPolicySnapshot snapshot, Func<string, bool> userCanRead)
    {
        var destination = DestinationFromOrigin(ev.Origin);
        var topHost = ev.TopOrigin is null ? null : BrowserUploadDestination.NormalizeHost(ev.TopOrigin);
        var s = snapshot.Settings;
        var detectorConfig = snapshot.Active ? s.DetectorConfig() : null;
        var configKey = snapshot.Active ? $"{snapshot.PolicyId}|{snapshot.PolicyVersion}|{snapshot.ResolvedHash}" : "none";

        var verdicts = new List<BrowserUploadFileVerdict>();
        for (var i = 0; i < ev.Files.Count; i++)
        {
            var f = ev.Files[i];
            var ext = Extension(f.Name);
            var inScope = !snapshot.Active || snapshot.Settings.AllFiles || (ext is not null && s.MonitoredExtensions.Contains(ext));
            var monitored = ext is not null && s.MonitoredExtensions.Contains(ext);
            var candidates = ev.Candidates is { } c && i < c.Count ? c[i] : new List<string>();
            var path = ResolvePath(f, candidates, userCanRead);

            BrowserUploadFileAnalysis analysis;
            string identity;
            if (!inScope)
            {
                analysis = _analyzer.NotAnalyzed(path, ext, monitored, detectorConfig is not null, "not analyzed: outside the policy's file scope");
                identity = path is null ? "unverified" : "metadata_match";
            }
            else if (path is null)
            {
                analysis = _analyzer.Analyze(null, ext, detectorConfig, configKey, monitored);
                identity = "unverified";
            }
            else
            {
                analysis = _analyzer.Analyze(path, ext, detectorConfig, configKey, monitored);
                if (analysis.Size is { } size && size != f.Size)
                {
                    identity = "mismatch";
                }
                else if (f.Sha256 is not null && analysis.Sha256 is not null)
                {
                    identity = string.Equals(f.Sha256, analysis.Sha256, StringComparison.Ordinal) ? "verified_hash" : "mismatch";
                }
                else
                {
                    identity = "metadata_match";
                }
                if (identity == "mismatch")
                {
                    // The bytes the browser holds are not the bytes analyzed:
                    // never decide on a stale result.
                    analysis = _analyzer.NotAnalyzed(path, ext, monitored, detectorConfig is not null,
                        "the file changed after it was selected; the selected version could not be analyzed") with
                    {
                        ContentScanStatus = detectorConfig is null ? BrowserUploadScanStatuses.NotEnabled : BrowserUploadScanStatuses.Stale,
                    };
                }
            }
            if (analysis.Size is null && path is null)
            {
                analysis = analysis with { Size = f.Size };
            }

            var decision = inScope
                ? BrowserUploadPolicyEvaluator.Evaluate(snapshot, analysis, destination, topHost)
                : new BrowserUploadDecision(snapshot.Active ? BrowserUploadPolicyTypes.MonitorBrowserUploads : "none", snapshot.PolicyId, snapshot.PolicyVersion,
                    snapshot.Active ? s.Action : null, BrowserUploadActions.Allow,
                    snapshot.Active ? BrowserUploadDecisionReasons.DefaultAllow : BrowserUploadDecisionReasons.NoPolicy, "scope:out_of_scope",
                    BrowserUploadActions.Monitor, BrowserUploadEnforcement.NotRequested);
            var risk = BrowserUploadRiskScorer.Score(analysis, destination, decision);
            verdicts.Add(new BrowserUploadFileVerdict(f, path, identity, inScope, analysis, decision, risk));
        }

        var attemptDecision = verdicts.Select(v => v.Decision.Decision).OrderByDescending(Severity).First();
        var effective = EffectiveAction(snapshot, attemptDecision);
        var now = _now();
        var expires = now + DecisionValidity;
        var token = Token(ev.Id, attemptDecision, effective, snapshot.PolicyVersion, expires);
        var message = new BxDecision(
            ev.Id, attemptDecision, effective,
            verdicts.Where(v => v.Decision.Decision == attemptDecision).Select(v => v.Decision.Reason).Distinct().Take(8).ToList(),
            UserMessage(effective, verdicts, destination),
            verdicts.Max(v => v.Risk.Score),
            snapshot.PolicyVersion,
            now.ToString("O"), expires.ToString("O"), token,
            verdicts.Select(v => new BxDecisionFile(
                v.File.Name, v.Decision.Decision, v.Analysis.Classification, v.Analysis.ContentScanStatus, v.Identity,
                v.Analysis.PiiFindings.Select(p => new BxPiiCount(p.Type, p.Count)).ToList())).ToList());
        return new BrowserUploadAttemptDecision(ev, snapshot, destination, topHost, verdicts, attemptDecision, effective, now, expires, message);
    }

    // What the extension will do. Without an active policy whose
    // enforcement is "extension", nothing is withheld (monitor).
    public static string EffectiveAction(BrowserUploadPolicySnapshot snapshot, string decision) =>
        !snapshot.Active || !snapshot.Settings.ExtensionEnforcement || snapshot.Settings.Action == BrowserUploadActions.Monitor
            ? BrowserUploadActions.Monitor
            : decision;

    public static int Severity(string decision) => decision switch { "block" => 2, "warn" => 1, _ => 0 };

    public bool VerifyToken(BrowserUploadAttemptDecision d, string? token) =>
        token is not null
        && CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(token),
            Encoding.ASCII.GetBytes(Token(d.Evaluate.Id, d.Decision, d.EffectiveAction, d.Snapshot.PolicyVersion, d.ExpiresAt)));

    private string Token(string id, string decision, string effective, string? policyVersion, DateTime expires)
    {
        var mac = HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes($"aegis-bu-v1|{id}|{decision}|{effective}|{policyVersion}|{expires.Ticks}"));
        return Convert.ToBase64String(mac).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    public static BrowserUploadDestinationInfo DestinationFromOrigin(string? origin)
    {
        var host = origin is null ? null : BrowserUploadDestination.NormalizeHost(origin);
        if (host is null) return BrowserUploadDestinationInfo.None;
        return new BrowserUploadDestinationInfo(host, "extension", "high",
            UploadDomainMatchlist.IsUploadDomain(host) ? "known_upload_service" : "other");
    }

    private static string? Extension(string name)
    {
        var dot = name.LastIndexOf('.');
        if (dot <= 0 || dot == name.Length - 1) return null;
        var e = name[(dot + 1)..].ToLowerInvariant();
        return e.Length <= 16 && e.All(char.IsLetterOrDigit) ? e : null;
    }

    // The host's dialog observations are hints. One is used only if it is a
    // usable path, its file name is the browser's, the browser's user can
    // read it, and size and last-modified time match what the browser holds.
    private static string? ResolvePath(BxFile file, IReadOnlyList<string> candidates, Func<string, bool> userCanRead)
    {
        foreach (var candidate in candidates.Take(BrowserExtensionProtocol.MaxCandidatesPerFile))
        {
            try
            {
                if (!BrowserUploadFileAnalyzer.IsUsablePath(candidate)) continue;
                if (!string.Equals(System.IO.Path.GetFileName(candidate), file.Name, StringComparison.OrdinalIgnoreCase)) continue;
                if (!userCanRead(candidate)) continue;
                var fi = new FileInfo(candidate);
                if (!fi.Exists || fi.Length != file.Size) continue;
                var mtimeMs = new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeMilliseconds();
                if (Math.Abs(mtimeMs - file.LastModified) > MtimeToleranceMs) continue;
                return fi.FullName;
            }
            catch (Exception)
            {
                // Not usable; try the next hint.
            }
        }
        return null;
    }

    // Shown to the user by the extension. Categories and counts only.
    private static string UserMessage(string effective, IReadOnlyList<BrowserUploadFileVerdict> files, BrowserUploadDestinationInfo destination)
    {
        if (effective is BrowserUploadActions.Allow or BrowserUploadActions.Monitor) return "";
        var worst = files.OrderByDescending(f => Severity(f.Decision.Decision)).First();
        var why = worst.Decision.Reason switch
        {
            BrowserUploadDecisionReasons.SensitiveContent =>
                $"\"{worst.File.Name}\" contains {string.Join(", ", worst.Analysis.PiiFindings.Select(p => $"{p.Type.Replace('_', ' ')} x{p.Count}"))}",
            BrowserUploadDecisionReasons.BlockedDestination => $"uploads to {destination.Host} are not allowed",
            BrowserUploadDecisionReasons.BlockedFileCategory => $"{worst.Analysis.FileCategory.Replace('_', ' ')} files may not be uploaded",
            BrowserUploadDecisionReasons.FileTooLarge => $"\"{worst.File.Name}\" is larger than allowed",
            BrowserUploadDecisionReasons.IncompleteScan =>
                $"\"{worst.File.Name}\" could not be fully checked ({worst.Analysis.ContentScanStatus.Replace('_', ' ')})",
            BrowserUploadDecisionReasons.UnknownDestination => "the destination could not be identified",
            _ => "it does not meet the upload policy",
        };
        var text = effective == BrowserUploadActions.Block
            ? $"Aegis-DLP blocked this upload: {why}."
            : $"Aegis-DLP warning: {why}.";
        return text.Length <= 300 ? text : text[..297] + "...";
    }
}

// Attempts between decision and outcome, and the events they become.
// Thread-safe; bounded.
public sealed class BrowserUploadAttemptTracker
{
    public const int MaxAttempts = 512;
    public static readonly TimeSpan OutcomeWindow = TimeSpan.FromMinutes(2);

    private readonly object _lock = new();
    private readonly Dictionary<string, Attempt> _attempts = new(StringComparer.Ordinal);
    private readonly BrowserUploadDecisionEngine _engine;
    private readonly BrowserUploadFileAnalyzer _analyzer;
    private readonly Action<BrowserUploadEventItem> _sink;
    private readonly Func<DateTime> _now;
    private readonly bool _reportFullPath;

    private sealed class Attempt
    {
        public required BxEvaluate Evaluate { get; init; }
        public required BxHostHello Host { get; init; }
        public required List<BrowserUploadStateEntry> States { get; init; }
        public required DateTime RequestedAt { get; init; }
        public BrowserUploadAttemptDecision? Decision { get; set; }
    }

    public BrowserUploadAttemptTracker(
        BrowserUploadDecisionEngine engine, BrowserUploadFileAnalyzer analyzer, Action<BrowserUploadEventItem> sink,
        Func<DateTime>? now = null, bool reportFullPath = false)
    {
        _engine = engine;
        _analyzer = analyzer;
        _sink = sink;
        _now = now ?? (() => DateTime.UtcNow);
        _reportFullPath = reportFullPath;
    }

    public int Pending { get { lock (_lock) return _attempts.Count; } }

    // Central Enforcement Engine: the extension carries out block / warn in
    // the browser; the outcome it reported is recorded there (never executed
    // again by the agent). Null = not recorded (tests, older wiring).
    public Enforcement.IEnforcementEngine? EnforcementEngine { get; set; }

    // False if the attempt id is already known (a replayed evaluate) or the
    // tracker is full.
    public bool DecisionRequested(BxEvaluate ev, BxHostHello host)
    {
        lock (_lock)
        {
            if (_attempts.ContainsKey(ev.Id) || _attempts.Count >= MaxAttempts) return false;
            var observed = ClampToNow(ev.ObservedAt);
            var states = new List<BrowserUploadStateEntry>();
            if (ev.Mechanism == "file_input") states.Add(new(BrowserUploadStates.FileSelected, observed));
            states.Add(new(BrowserUploadStates.AttemptObserved, observed));
            states.Add(new(BrowserUploadStates.DecisionRequested, _now().ToString("O")));
            _attempts[ev.Id] = new Attempt { Evaluate = ev, Host = host, States = states, RequestedAt = _now() };
            return true;
        }
    }

    public void DecisionReturned(BrowserUploadAttemptDecision d)
    {
        lock (_lock)
        {
            if (!_attempts.TryGetValue(d.Evaluate.Id, out var a)) return;
            a.Decision = d;
            a.States.Add(new(BrowserUploadStates.DecisionReturned, d.DecidedAt.ToString("O")));
        }
    }

    // The agent could not decide (analysis failed): forget the attempt; the
    // extension applies its fallback and reports it.
    public void Abandon(string attemptId)
    {
        lock (_lock) _attempts.Remove(attemptId);
    }

    // Returns false when the attempt is unknown (never evaluated here, or
    // already finalized) -- the caller answers unknown_attempt.
    public bool RecordOutcome(BxOutcome o)
    {
        Attempt? a;
        lock (_lock)
        {
            if (!_attempts.TryGetValue(o.Id, out a) || a.Decision is null) return false;
            _attempts.Remove(o.Id);
        }
        var d = a.Decision;
        var verified = _engine.VerifyToken(d, o.Token);
        var at = ClampToNow(o.At);
        var (status, final, detail) = Classify(d, o.Outcome, verified, a.Host);
        var states = new List<BrowserUploadStateEntry>(a.States);
        AppendFinal(states, final, at);
        Emit(a.Evaluate, a.Host, d, "agent", null, states, status, o.Outcome, verified, at, detail);
        return true;
    }

    // A fallback the extension applied. If this agent had decided the same
    // attempt (the decision arrived too late), the timeline shows it.
    public void RecordFallback(BxFallbackReport r, BxHostHello host, BrowserUploadPolicySnapshot snapshot)
    {
        Attempt? existing;
        lock (_lock)
        {
            _attempts.TryGetValue(r.Id, out existing);
            _attempts.Remove(r.Id);
        }
        var ev = new BxEvaluate(r.Id, r.Mechanism, r.Frame, r.Origin, r.TopOrigin, r.Files, r.ObservedAt);
        var observed = ClampToNow(r.ObservedAt);
        var at = ClampToNow(r.At);
        var states = existing?.States.ToList() ?? new List<BrowserUploadStateEntry>();
        if (existing is null)
        {
            if (r.Mechanism == "file_input") states.Add(new(BrowserUploadStates.FileSelected, observed));
            states.Add(new(BrowserUploadStates.AttemptObserved, observed));
        }
        // The agent saw the attempt (or the extension gave up waiting): a
        // timeout. Otherwise the extension could not reach the agent at all.
        states.Add(new(existing is not null || r.Reason == "decision_timeout"
            ? BrowserUploadStates.DecisionTimeout : BrowserUploadStates.EnforcementUnavailable, at));
        var withheld = r.Outcome == "withheld";
        AppendFinal(states, withheld ? BrowserUploadStates.Blocked : BrowserUploadStates.AllowedToProceed, at);

        // No decision was applied: describe the files from what the browser
        // reported, without reading them now (they may have changed since).
        var destination = BrowserUploadDecisionEngine.DestinationFromOrigin(r.Origin);
        var topHost = r.TopOrigin is null ? null : BrowserUploadDestination.NormalizeHost(r.TopOrigin);
        var fallbackDecision = withheld ? BrowserUploadActions.Block : BrowserUploadActions.Allow;
        var verdicts = r.Files.Select(f =>
        {
            var ext = f.Name.Contains('.') ? f.Name[(f.Name.LastIndexOf('.') + 1)..].ToLowerInvariant() : null;
            var analysis = _analyzer.NotAnalyzed(null, ext, ext is not null && snapshot.Settings.MonitoredExtensions.Contains(ext), snapshot.Active,
                $"not analyzed: no decision was obtained ({r.Reason.Replace('_', ' ')})") with { Size = f.Size };
            var decision = new BrowserUploadDecision(
                snapshot.Active ? BrowserUploadPolicyTypes.MonitorBrowserUploads : "none", snapshot.PolicyId, snapshot.PolicyVersion,
                snapshot.Active ? snapshot.Settings.Action : null, fallbackDecision, "decision_unavailable", $"fallback:{r.FallbackMode}",
                fallbackDecision, BrowserUploadEnforcement.NotRequested);
            return new BrowserUploadFileVerdict(f, null, "unverified", true, analysis, decision, BrowserUploadRiskScorer.Score(analysis, destination, decision));
        }).ToList();
        var d = new BrowserUploadAttemptDecision(ev, snapshot, destination, topHost, verdicts, fallbackDecision, fallbackDecision, _now(), _now(), null);
        var status = withheld ? BrowserUploadPhase2Enforcement.FallbackBlocked : BrowserUploadPhase2Enforcement.FallbackAllowed;
        Emit(ev, host, d, "fallback", r.FallbackMode, states, status, r.Outcome, false, at,
            $"no decision ({r.Reason.Replace('_', ' ')}); {r.FallbackMode.Replace('_', '-')} applied by the extension");
    }

    // Attempts whose outcome never arrived. Call periodically.
    public int Sweep()
    {
        List<Attempt> expired;
        var now = _now();
        lock (_lock)
        {
            expired = _attempts.Values.Where(a => now - a.RequestedAt > OutcomeWindow).ToList();
            foreach (var a in expired) _attempts.Remove(a.Evaluate.Id);
        }
        foreach (var a in expired.Where(a => a.Decision is not null))
        {
            var states = new List<BrowserUploadStateEntry>(a.States) { new(BrowserUploadStates.OutcomeUnknown, now.ToString("O")) };
            Emit(a.Evaluate, a.Host, a.Decision!, "agent", null, states, BrowserUploadPhase2Enforcement.OutcomeNotReported, null, false, now.ToString("O"),
                "the extension did not report what it did with this decision");
        }
        return expired.Count;
    }

    // (enforcement status, final state, detail) for a decision and the
    // outcome the extension reported.
    internal static (string Status, string Final, string? Detail) Classify(BrowserUploadAttemptDecision d, string outcome, bool verified, BxHostHello host)
    {
        var e = d.EffectiveAction;
        string released = e switch
        {
            BrowserUploadActions.Monitor => d.Snapshot.Active && d.Snapshot.Settings.ExtensionEnforcement
                ? BrowserUploadPhase2Enforcement.MonitorOnly : BrowserUploadPhase2Enforcement.NotEnforced,
            BrowserUploadActions.Allow => BrowserUploadPhase2Enforcement.Allowed,
            BrowserUploadActions.Warn => BrowserUploadPhase2Enforcement.WarnedNotified,
            _ => BrowserUploadPhase2Enforcement.EnforcementFailed,
        };
        return outcome switch
        {
            "withheld" when e == BrowserUploadActions.Block && verified =>
                (BrowserUploadPhase2Enforcement.Blocked, BrowserUploadStates.Blocked, "the extension kept the files from the page"),
            "withheld" when e == BrowserUploadActions.Block =>
                (BrowserUploadPhase2Enforcement.OutcomeUnverified, BrowserUploadStates.OutcomeUnknown, "a block was reported without this decision's token"),
            "released" when released == BrowserUploadPhase2Enforcement.EnforcementFailed =>
                (BrowserUploadPhase2Enforcement.EnforcementFailed, BrowserUploadStates.EnforcementFailed, "the files were handed to the page despite a block decision"),
            "released" when e == BrowserUploadActions.Warn && d.Snapshot.Settings.WarnMode != "notify" =>
                (BrowserUploadPhase2Enforcement.EnforcementFailed, BrowserUploadStates.EnforcementFailed, "released without the confirmation the warning requires"),
            "released" => (released, BrowserUploadStates.AllowedToProceed, null),
            "user_proceeded" when e == BrowserUploadActions.Warn =>
                (BrowserUploadPhase2Enforcement.WarnedProceeded, BrowserUploadStates.AllowedToProceed, "the user chose to continue after the warning"),
            "user_cancelled" when e == BrowserUploadActions.Warn =>
                (BrowserUploadPhase2Enforcement.WarnedCancelled, BrowserUploadStates.Blocked, "the user cancelled after the warning"),
            "superseded" => (BrowserUploadPhase2Enforcement.Superseded, BrowserUploadStates.OutcomeUnknown, "replaced by a new selection before it was settled"),
            "withhold_failed" => (BrowserUploadPhase2Enforcement.EnforcementFailed, BrowserUploadStates.EnforcementFailed, "the files could not be kept from the page"),
            "release_failed" => (BrowserUploadPhase2Enforcement.EnforcementFailed, BrowserUploadStates.EnforcementFailed, "the files could not be handed back to the page"),
            _ => (BrowserUploadPhase2Enforcement.EnforcementFailed, BrowserUploadStates.EnforcementFailed, $"outcome {outcome} does not match the decision"),
        };
    }

    // One enforcement result per upload attempt (not per file), only where
    // the policy asked for enforcement: block or warn.
    internal static (string Action, Enforcement.AdapterOutcome Outcome)? EnforcementOutcomeOf(string status, bool verified, string? detail)
    {
        static Enforcement.AdapterOutcome Ok(string code, string text, bool v) => Enforcement.AdapterOutcome.Success(code, text, v);
        static Enforcement.AdapterOutcome Bad(string code, string text, bool attempted) => Enforcement.AdapterOutcome.Fail(code, text, attempted);
        var block = Enforcement.EnforcementActions.Block;
        var warn = Enforcement.EnforcementActions.WarnUser;
        return status switch
        {
            BrowserUploadPhase2Enforcement.Blocked => (block, Ok("upload_withheld", detail ?? "the extension kept the files from the page", verified)),
            BrowserUploadPhase2Enforcement.FallbackBlocked => (block, Ok("fallback_blocked", detail ?? "blocked by the extension's fail-closed fallback (no agent decision)", false)),
            BrowserUploadPhase2Enforcement.OutcomeUnverified => (block, Ok("block_unverified", detail ?? "a block was reported without this decision's token", false)),
            BrowserUploadPhase2Enforcement.EnforcementFailed => (block, Bad("upload_not_prevented", detail ?? "the extension did not prevent the upload", true)),
            BrowserUploadPhase2Enforcement.OutcomeNotReported => (block, Bad("outcome_not_reported", detail ?? "the extension did not report what it did; the effect is unknown", false)),
            BrowserUploadPhase2Enforcement.WarnedNotified => (warn, Ok("warned_notified", detail ?? "the extension showed a warning", false)),
            BrowserUploadPhase2Enforcement.WarnedProceeded => (warn, Ok("warned_user_proceeded", detail ?? "the user continued after the warning", true)),
            BrowserUploadPhase2Enforcement.WarnedCancelled => (warn, Ok("warned_user_cancelled", detail ?? "the user cancelled after the warning", true)),
            _ => null,
        };
    }

    private void RecordEnforcement(BxEvaluate ev, BrowserUploadAttemptDecision d, string status, bool verified, string? detail)
    {
        if (EnforcementEngine is null || EnforcementOutcomeOf(status, verified, detail) is not { } r) return;
        try
        {
            EnforcementEngine.RecordModuleOutcome(new Enforcement.EnforcementRequest
            {
                RequestId = Guid.NewGuid().ToString(),
                Origin = Enforcement.EnforcementOrigins.ModuleReported,
                SourceModule = "browser_upload",
                Action = r.Action,
                TargetType = Enforcement.EnforcementTargetTypes.BrowserUpload,
                TargetId = "attempt:" + ev.Id,
                Policy = new Enforcement.EnforcementPolicyRef(PolicyId: d.Snapshot.PolicyId, ReasonCode: d.EffectiveAction),
                ReasonCode = status,
                RequestedAt = new DateTimeOffset(d.DecidedAt, TimeSpan.Zero),
                IdempotencyKey = "browser_upload:" + ev.Id,
            }, r.Outcome, adapterName: "browser-extension");
        }
        catch (Exception)
        {
            // Recording never changes the upload decision or its event.
        }
    }

    private static void AppendFinal(List<BrowserUploadStateEntry> states, string final, string at)
    {
        if (final == BrowserUploadStates.AllowedToProceed)
        {
            states.Add(new(BrowserUploadStates.AllowedToProceed, at));
            states.Add(new(BrowserUploadStates.OutcomeUnknown, at)); // no completion signal exists
        }
        else
        {
            states.Add(new(final, at));
        }
    }

    private void Emit(
        BxEvaluate ev, BxHostHello host, BrowserUploadAttemptDecision d, string decisionSource, string? fallbackMode,
        List<BrowserUploadStateEntry> states, string status, string? outcome, bool verified, string enforcedAt, string? detail)
    {
        var final = states[^1].State;
        var inScope = d.Files.Where(f => f.InScope).ToList();
        if (inScope.Count == 0) return;
        RecordEnforcement(ev, d, status, verified, detail);
        var alert = status is not (BrowserUploadPhase2Enforcement.Allowed or BrowserUploadPhase2Enforcement.MonitorOnly
            or BrowserUploadPhase2Enforcement.NotEnforced or BrowserUploadPhase2Enforcement.Superseded);
        for (var i = 0; i < d.Files.Count; i++)
        {
            var v = d.Files[i];
            if (!v.InScope) continue;
            var detection = new BrowserFileDialogDetection
            {
                TimestampUtc = DateTime.Parse(ClampToNow(ev.ObservedAt), null, System.Globalization.DateTimeStyles.RoundtripKind),
                BrowserProcessName = host.Browser == "edge" ? "msedge" : "chrome",
                BrowserProcessId = 0,
                SelectedFilePath = v.Path,
                SelectedFileExtension = v.File.Name.Contains('.') ? v.File.Name[(v.File.Name.LastIndexOf('.') + 1)..] : null,
                Confidence = BrowserUploadConfidence.High,
                Notes = "",
            };
            var baseEvent = BrowserUploadEventBuilder.Build(detection, d.Destination, v.Analysis, v.Decision, v.Risk, d.Snapshot, _reportFullPath, d.DecidedAt);
            var evidence = new List<string> { "upload_attempt_observed", "destination_from_extension" };
            if (ev.Mechanism == "file_input") evidence.Insert(0, BrowserUploadEvidence.ObservedFileSelection);
            if (v.Path is not null) evidence.Add("file_dialog_path");
            var prevented = final == BrowserUploadStates.Blocked;
            _sink(baseEvent with
            {
                SchemaVersion = 3,
                SelectedFileName = v.File.Name,
                Confidence = BrowserUploadConfidence.High,
                CorroboratingDomain = null,
                Notes = Notes(ev.Mechanism, status, d, final),
                Evidence = evidence,
                UploadStatus = prevented ? "prevented" : "unknown",
                DestinationSource = d.Destination.Host is null ? "none" : "extension",
                DestinationConfidence = d.Destination.Host is null ? "none" : "high",
                EffectiveAction = d.EffectiveAction,
                EnforcementStatus = status,
                Alert = alert || v.Risk.Score >= d.Snapshot.Settings.AlertMinRisk,
                Source = "extension",
                AttemptId = ev.Id,
                AttemptFileIndex = i,
                AttemptFileCount = d.Files.Count,
                Mechanism = ev.Mechanism,
                FrameType = ev.Frame,
                TopDestinationHost = d.TopHost,
                BrowserVersion = host.BrowserVersion,
                ExtensionVersion = host.ExtensionVersion,
                HostVersion = host.HostVersion,
                ProtocolVersion = BrowserExtensionProtocol.Version,
                EnforcementMode = d.Snapshot.Active ? d.Snapshot.Settings.Enforcement : BrowserUploadEnforcementModes.Off,
                FallbackMode = fallbackMode ?? d.Snapshot.Settings.FallbackMode,
                DecisionSource = decisionSource,
                AttemptDecision = d.Decision,
                FileIdentity = v.Identity,
                UploadState = final,
                StateHistory = states,
                Outcome = outcome,
                OutcomeVerified = verified,
                DecidedAt = decisionSource == "agent" ? d.DecidedAt.ToString("O") : null,
                DecisionExpiresAt = decisionSource == "agent" ? d.ExpiresAt.ToString("O") : null,
                EnforcedAt = outcome is null ? null : enforcedAt,
                EnforcementDetail = detail,
            });
        }
    }

    private static string Notes(string mechanism, string status, BrowserUploadAttemptDecision d, string final)
    {
        var how = mechanism switch { "drag_drop" => "dropped onto", "paste" => "pasted into", _ => "selected for" };
        var text = $"A file was {how} a page on {d.Destination.Host ?? "an unidentified site"}, and the Aegis-DLP browser extension intercepted the attempt. ";
        text += final switch
        {
            BrowserUploadStates.Blocked => "The extension kept the file from the page, so this attempt could not upload it.",
            BrowserUploadStates.EnforcementFailed => "Enforcement failed: the file may have been handed to the page.",
            _ => "The file was handed to the page or the result is unknown; whether it was uploaded is not known.",
        };
        return text.Length <= 2000 ? text : text[..2000];
    }

    // Extension timestamps are the browser's clock: never later than now.
    private string ClampToNow(string iso)
    {
        var now = _now();
        if (!DateTimeOffset.TryParse(iso, out var t)) return now.ToString("O");
        var utc = t.UtcDateTime;
        return (utc > now ? now : utc < now - TimeSpan.FromDays(1) ? now : utc).ToString("O");
    }
}
