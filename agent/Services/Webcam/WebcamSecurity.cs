using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Services.Policy;

namespace EndpointDlp.Agent.Services;

// Webcam security: detects a phone (or a camera, when the installed model
// supports it) in front of the webcam and reports it. Two modes:
//   * log_only (default): report only.
//   * blackout: the session helper also covers the screen with the overlay
//     from WebcamPrivacy/Enforcement while the object is in view (see
//     WebcamBlackout.cs). The overlay always fails open and can always be
//     closed by the user (Ctrl+Shift+R).
// Architecture: docs/WEBCAM_INTEGRATION_ARCHITECTURE.md.
public static class WebcamPolicyTypes
{
    public const string MonitorWebcam = "monitor_webcam";
    public const string LogOnly = "log_only";
    public const string Blackout = "blackout";
}

public static class WebcamEventTypes
{
    public const string PhoneDetected = "phone_detected";
    public const string CameraDeviceDetected = "camera_device_detected";
    public const string MonitoringStarted = "webcam_monitoring_started";
    public const string MonitoringStopped = "webcam_monitoring_stopped";
    public const string Unavailable = "webcam_unavailable";
    public const string DetectionError = "webcam_detection_error";
}

public static class WebcamDetectionClasses
{
    public const string Phone = "phone";
    public const string Camera = "camera";
    public static bool IsKnown(string? c) => c is Phone or Camera;
}

public static class WebcamReasons
{
    // monitoring_stopped
    public const string PolicyDisabled = "policy_disabled";
    public const string SessionLocked = "session_locked";
    public const string SessionNotEligible = "session_not_eligible"; // excluded user, remote or disconnected session
    public const string HelperEnded = "helper_ended";                // logoff, or the session helper went away
    public const string AgentStopping = "agent_stopping";
    public const string SettingsChanged = "settings_changed";
    // unavailable. The camera library cannot tell "in use", "missing" and
    // "permission denied" apart.
    public const string CameraNotOpened = "camera_not_opened";
    public const string CameraDisconnected = "camera_disconnected";
    // detection_error
    public const string ModelUnavailable = "model_unavailable";
    public const string ModelRejected = "model_rejected"; // wrong hash, bad manifest, or the runtime refused it
    public const string InferenceFailed = "inference_failed";
    public const string CaptureFailed = "capture_failed";
    public const string WorkerCrashed = "worker_crashed";
    public const string WorkerStalled = "worker_stalled";

    public static readonly IReadOnlySet<string> Unavailability = new HashSet<string>(StringComparer.Ordinal) { CameraNotOpened, CameraDisconnected };
    public static readonly IReadOnlySet<string> Errors = new HashSet<string>(StringComparer.Ordinal)
        { ModelUnavailable, ModelRejected, InferenceFailed, CaptureFailed, WorkerCrashed, WorkerStalled };
}

public sealed record WebcamSecuritySettings(
    int CameraId, int CaptureFps, int DetectionIntervalSeconds, double? ConfidenceThreshold, int ThrottleSeconds,
    IReadOnlySet<string> MonitoredUsers, IReadOnlySet<string> ExcludedUsers,
    bool Blackout = false, int BlackoutSeconds = WebcamSecuritySettings.DefaultBlackoutSeconds)
{
    public const int DefaultBlackoutSeconds = 30;

    private static readonly IReadOnlySet<string> NoUsers = new HashSet<string>();

    public static readonly WebcamSecuritySettings Defaults = new(0, 2, 1, null, 60, NoUsers, NoUsers);

    public static WebcamSecuritySettings From(WebcamConfig? c) => c is null ? Defaults : new(
        Math.Clamp(c.CameraId ?? Defaults.CameraId, 0, 15),
        Math.Clamp(c.CaptureFps ?? Defaults.CaptureFps, 2, 5),
        Math.Clamp(c.DetectionIntervalSeconds ?? Defaults.DetectionIntervalSeconds, 1, 10),
        // null: the installed model's own recommended threshold.
        c.ConfidenceThreshold is >= 0.1 and <= 0.95 ? c.ConfidenceThreshold : null,
        Math.Clamp(c.ThrottleSeconds ?? Defaults.ThrottleSeconds, 10, 3600),
        Users(c.MonitoredUsers), Users(c.ExcludedUsers),
        c.Mode == WebcamPolicyTypes.Blackout,
        Math.Clamp(c.BlackoutSeconds ?? DefaultBlackoutSeconds, 5, 600));

    // Same user matching as the other modules: "DOMAIN\alice" == "alice".
    private static IReadOnlySet<string> Users(List<string>? names) =>
        (names ?? new()).Select(ScreenshotUsers.Normalize).Where(u => u.Length > 0).ToHashSet(StringComparer.Ordinal);

    // An unknown user is never monitored when the policy names users: it
    // could be one of the excluded ones.
    public bool Covers(string? userName)
    {
        var user = ScreenshotUsers.Normalize(userName);
        if (user.Length == 0) return MonitoredUsers.Count == 0 && ExcludedUsers.Count == 0;
        return !ExcludedUsers.Contains(user) && (MonitoredUsers.Count == 0 || MonitoredUsers.Contains(user));
    }
}

public sealed record WebcamPolicySnapshot(bool Active, WebcamSecuritySettings Settings, PolicyProvenance Provenance)
{
    public static readonly WebcamPolicySnapshot Off = new(false, WebcamSecuritySettings.Defaults, PolicyProvenance.None);

    public static WebcamPolicySnapshot FromPolicies(IReadOnlyList<PolicyItem> policies, string? resolvedHash)
    {
        var item = policies.FirstOrDefault(p => p.Type == WebcamPolicyTypes.MonitorWebcam && p.Enabled);
        if (item is null) return Off;
        // A mode this build does not know (a newer manager) must not fall
        // back to capturing: the module stays off.
        if (item.WebcamConfig?.Mode is { } mode && mode is not (WebcamPolicyTypes.LogOnly or WebcamPolicyTypes.Blackout)) return Off;
        return new(true, WebcamSecuritySettings.From(item.WebcamConfig), PolicyProvenance.Of(item, resolvedHash));
    }

    public HelperWebcamPolicy ToHelperPolicy() =>
        new(Settings.CameraId, Settings.CaptureFps, Settings.DetectionIntervalSeconds, Settings.ConfidenceThreshold,
            Settings.Blackout, Settings.BlackoutSeconds);

    public string Mode => Settings.Blackout ? WebcamPolicyTypes.Blackout : WebcamPolicyTypes.LogOnly;
}

public sealed class WebcamPolicyState
{
    private WebcamPolicySnapshot _current = WebcamPolicySnapshot.Off;
    public WebcamPolicySnapshot Current => Volatile.Read(ref _current);
    public event Action? Changed;

    public void Apply(WebcamPolicySnapshot next)
    {
        Volatile.Write(ref _current, next);
        Changed?.Invoke();
    }
}

// Decides, per session, whether the camera may be used: the policy is on, it
// covers the session's user, and that session is the active, unlocked
// console session. A remote session is refused (the camera would show
// somebody other than the remote user), and so is one whose lock state
// Windows does not report.
public sealed class WebcamSessionGate
{
    private readonly WebcamPolicyState _policy;
    private readonly IWindowsUserSessions _sessions;

    // Policy or session state changed: the supervisor re-checks at once.
    public event Action? Changed;

    public WebcamSessionGate(WebcamPolicyState policy, IWindowsUserSessions sessions, SessionChangeNotifications? notifications = null)
    {
        _policy = policy;
        _sessions = sessions;
        policy.Changed += () => Changed?.Invoke();
        if (notifications is not null)
        {
            notifications.Changed += (_, _, _) =>
            {
                if (_policy.Current.Active) Changed?.Invoke();
            };
        }
    }

    public bool PolicyActive => _policy.Current.Active;

    public HelperWebcamPolicy? HelperPolicyFor(InteractiveSessionInfo session) =>
        WhyNot(session) is null ? _policy.Current.ToHelperPolicy() : null;

    // Null when capture is allowed, else the WebcamReasons value.
    public string? WhyNot(InteractiveSessionInfo session)
    {
        var policy = _policy.Current;
        if (!policy.Active) return WebcamReasons.PolicyDisabled;
        if (!policy.Settings.Covers(session.UserName)) return WebcamReasons.SessionNotEligible;
        var console = ConsoleAttribution.Decide(_sessions.ActiveConsoleSessionId(), _sessions.Enumerate());
        if (console == ConsoleAttribution.LockedConsole) return WebcamReasons.SessionLocked;
        return console.SessionId == session.SessionId ? null : WebcamReasons.SessionNotEligible;
    }
}

// Null class: a status event (started, stopped, unavailable, error).
public sealed record WebcamSubject(string? DetectionClass, double Confidence);
public sealed record WebcamDecision(bool Report, string Reason);

// Registered with the central policy evaluator like the other modules, so
// events carry the same policy provenance.
public sealed class WebcamPolicyRuleSet : IPolicyRuleSet<WebcamPolicySnapshot, WebcamSubject, WebcamDecision>
{
    public static readonly WebcamPolicyRuleSet Instance = new();
    public string Module => "webcam";
    public PolicyProvenance ProvenanceOf(WebcamPolicySnapshot s, WebcamDecision? d) => s.Provenance;
    public bool Applies(WebcamPolicySnapshot s) => s.Active;
    public string EnforcementModeOf(WebcamPolicySnapshot s) =>
        s.Settings.Blackout ? PolicyEnforcementModes.Enforced : PolicyEnforcementModes.Observational;

    public WebcamDecision Evaluate(WebcamPolicySnapshot s, WebcamSubject d) =>
        d.DetectionClass is null ? new(true, "status")
        : !WebcamDetectionClasses.IsKnown(d.DetectionClass) ? new(false, "unknown_class")
        : s.Settings.ConfidenceThreshold is { } min && d.Confidence < min ? new(false, "below_threshold")
        : new(true, "device_detected");

    public (string Action, string ModuleAction, string Reason, string Explanation, string? MatchedRule) Describe(WebcamDecision d) => (
        d.Report ? PolicyActions.Warn : PolicyActions.Allow, d.Report ? "log" : "ignore", d.Reason, $"webcam: {d.Reason}", null);

    public WebcamDecision? OnEvaluationFailure(WebcamPolicySnapshot s, WebcamSubject d, Exception e) => new(false, "evaluation_failed");
}
