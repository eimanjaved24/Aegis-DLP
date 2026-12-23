using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging.Abstractions;

namespace EndpointDlp.Agent.Services;

// ---------------------------------------------------------------------------
// Helper side (runs inside the user's session, never in Session 0).
// ---------------------------------------------------------------------------

public interface IUserNotificationPresenter
{
    // Shows the notification and reports whether its window was confirmed on
    // screen. Must not wait for the user to close it.
    Task<UserNotificationResult> ShowAsync(UserNotification notification, CancellationToken ct);
}

public static class UserNotificationPresenters
{
    public static IUserNotificationPresenter Default { get; } =
        OperatingSystem.IsWindows() ? new WindowsDialogNotificationPresenter() : new UnsupportedNotificationPresenter();
}

public sealed class UnsupportedNotificationPresenter : IUserNotificationPresenter
{
    public Task<UserNotificationResult> ShowAsync(UserNotification n, CancellationToken ct) =>
        Task.FromResult(new UserNotificationResult(n.NotificationId, false, UserNotificationFailures.NotSupported));
}

// A standard Windows message box on its own thread (top-most, no owner, so it
// is not injected into any application's window). "Displayed" is reported
// only after the dialog window is found visible on that thread -- the call
// having been made is not enough.
[SupportedOSPlatform("windows")]
public sealed class WindowsDialogNotificationPresenter : IUserNotificationPresenter
{
    public const int MaxOpen = 3;
    private static readonly TimeSpan ConfirmTimeout = TimeSpan.FromSeconds(3);
    private int _open;

    public async Task<UserNotificationResult> ShowAsync(UserNotification n, CancellationToken ct)
    {
        if (Interlocked.Increment(ref _open) > MaxOpen)
        {
            Interlocked.Decrement(ref _open);
            return new UserNotificationResult(n.NotificationId, false, UserNotificationFailures.Busy);
        }

        var threadId = new TaskCompletionSource<uint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var failed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try
            {
                threadId.TrySetResult(GetCurrentThreadId());
                var icon = n.Severity switch
                {
                    UserNotificationSeverities.Critical => MB_ICONERROR,
                    UserNotificationSeverities.Warning => MB_ICONWARNING,
                    _ => MB_ICONINFORMATION,
                };
                var r = MessageBoxW(IntPtr.Zero, n.Message, "Aegis DLP - " + n.Title, MB_OK | icon | MB_TOPMOST | MB_SETFOREGROUND);
                if (r == 0) failed.TrySetResult(true);
            }
            catch
            {
                failed.TrySetResult(true);
            }
            finally
            {
                Interlocked.Decrement(ref _open);
            }
        })
        { IsBackground = true, Name = "aegis-user-notification" };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();

        var tid = await threadId.Task.WaitAsync(ct);
        var deadline = DateTime.UtcNow + ConfirmTimeout;
        while (DateTime.UtcNow < deadline)
        {
            if (failed.Task.IsCompleted)
                return new UserNotificationResult(n.NotificationId, false, UserNotificationFailures.DisplayFailed);
            if (HasVisibleWindow(tid))
                return new UserNotificationResult(n.NotificationId, true, null);
            await Task.Delay(50, ct);
        }
        return new UserNotificationResult(n.NotificationId, false, UserNotificationFailures.WindowNotShown);
    }

    private static bool HasVisibleWindow(uint threadId)
    {
        var found = false;
        EnumThreadWindows(threadId, (hwnd, _) =>
        {
            if (IsWindowVisible(hwnd)) { found = true; return false; }
            return true;
        }, IntPtr.Zero);
        return found;
    }

    private const uint MB_OK = 0x0, MB_ICONERROR = 0x10, MB_ICONWARNING = 0x30, MB_ICONINFORMATION = 0x40;
    private const uint MB_SETFOREGROUND = 0x10000, MB_TOPMOST = 0x40000;

    private delegate bool EnumThreadWndProc(IntPtr hwnd, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    [DllImport("user32.dll")]
    private static extern bool EnumThreadWindows(uint threadId, EnumThreadWndProc callback, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hwnd);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();
}

// ---------------------------------------------------------------------------
// Service side.
// ---------------------------------------------------------------------------

public static class UserNotificationOutcomes
{
    public const string Displayed = "displayed";
    public const string Unavailable = "unavailable";
    public const string Suppressed = "suppressed";
}

public sealed record UserNotificationRequest(
    string Title,
    string Message,
    string Severity,
    // Same key within DedupeWindow = shown once (e.g. "usb:warn:<device>").
    string DedupeKey,
    // Null = every session with a helper; otherwise only that session.
    int? SessionId = null);

public sealed record UserNotificationDelivery(
    string Outcome,
    string Code,
    string Explanation,
    int SessionsTried,
    int SessionsDisplayed);

// Where helpers are found (SessionHelperSupervisor in production).
public interface IUserNotificationTargets
{
    IReadOnlyList<IHelperInstance> RunningHelpers { get; }
    // Null = unknown.
    bool? IsLocked(int sessionId);
}

// Delivers user-facing warnings through the per-session helper (the only
// component that runs on the user's desktop). Never shows anything from
// Session 0. Deduplicates and rate-limits so enforcement cannot spam the
// user, and reports exactly what happened: displayed (the helper saw the
// dialog on screen), unavailable (no session / helper / locked / failed),
// or suppressed (duplicate or rate limit).
public sealed class UserNotificationService
{
    public static readonly TimeSpan DedupeWindow = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan ReplyTimeout = TimeSpan.FromSeconds(8);
    public const int MaxPerMinute = 6;

    private readonly IUserNotificationTargets _targets;
    private readonly Func<DateTimeOffset> _clock;
    private readonly ILogger _logger;
    private readonly object _lock = new();
    private readonly Dictionary<string, DateTimeOffset> _recent = new(StringComparer.Ordinal);
    private readonly Queue<DateTimeOffset> _sent = new();

    public UserNotificationService(IUserNotificationTargets targets, Func<DateTimeOffset>? clock = null, ILogger<UserNotificationService>? logger = null)
    {
        _targets = targets;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _logger = logger ?? (ILogger)NullLogger.Instance;
    }

    public static string Sanitize(string text, int max)
    {
        var clean = new string(text.Select(c => c == '\n' ? c : char.IsControl(c) ? ' ' : c).ToArray()).Trim();
        return clean.Length <= max ? clean : clean[..(max - 1)] + "…";
    }

    public async Task<UserNotificationDelivery> NotifyAsync(UserNotificationRequest request, CancellationToken ct)
    {
        var title = Sanitize(request.Title, UserNotification.MaxTitleChars);
        var message = Sanitize(request.Message, UserNotification.MaxMessageChars);
        var severity = UserNotificationSeverities.All.Contains(request.Severity) ? request.Severity : UserNotificationSeverities.Warning;
        if (title.Length == 0 || message.Length == 0)
            return new(UserNotificationOutcomes.Unavailable, "empty_notification", "The notification has no title or message.", 0, 0);

        var now = _clock();
        lock (_lock)
        {
            foreach (var stale in _recent.Where(kv => now - kv.Value >= DedupeWindow).Select(kv => kv.Key).ToList()) _recent.Remove(stale);
            while (_sent.Count > 0 && now - _sent.Peek() >= TimeSpan.FromMinutes(1)) _sent.Dequeue();
            if (_recent.ContainsKey(request.DedupeKey))
                return new(UserNotificationOutcomes.Suppressed, "duplicate_suppressed", "The same warning was shown recently.", 0, 0);
            if (_sent.Count >= MaxPerMinute)
                return new(UserNotificationOutcomes.Suppressed, "rate_limited", $"More than {MaxPerMinute} warnings in a minute; this one was not shown.", 0, 0);
        }

        var helpers = _targets.RunningHelpers
            .Where(h => request.SessionId is null || h.Session.SessionId == request.SessionId)
            .ToList();
        if (helpers.Count == 0)
            return new(UserNotificationOutcomes.Unavailable, "no_interactive_session",
                request.SessionId is null ? "No user session has a running Aegis helper to show the warning." : "That session has no running Aegis helper.", 0, 0);

        var locked = helpers.Where(h => _targets.IsLocked(h.Session.SessionId) == true).ToList();
        var reachable = helpers.Except(locked).ToList();
        if (reachable.Count == 0)
            return new(UserNotificationOutcomes.Unavailable, "session_locked", "The user's session is locked; the warning was not shown.", helpers.Count, 0);

        lock (_lock)
        {
            _recent[request.DedupeKey] = now;
            _sent.Enqueue(now);
        }

        var displayed = 0;
        var reasons = new List<string>();
        foreach (var helper in reachable)
        {
            var n = new UserNotification(Guid.NewGuid().ToString("N"), title, message, severity);
            UserNotificationResult? r;
            try
            {
                r = await helper.NotifyAsync(n, ReplyTimeout, ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
            {
                _logger.LogWarning(ex, "[NOTIFY] Delivery to session {Session} failed.", helper.Session.SessionId);
                r = null;
            }
            if (r is { Displayed: true }) displayed++;
            else reasons.Add(r?.FailureReason ?? "no_reply");
        }

        if (displayed > 0)
            return new(UserNotificationOutcomes.Displayed, "displayed", $"Shown in {displayed} of {reachable.Count} session(s).", reachable.Count, displayed);
        lock (_lock) _recent.Remove(request.DedupeKey); // not shown: a later attempt may try again
        var code = reasons.Distinct().Count() == 1 ? reasons[0] : "delivery_failed";
        return new(UserNotificationOutcomes.Unavailable, code, "The warning could not be shown: " + string.Join(", ", reasons.Distinct()) + ".", reachable.Count, 0);
    }
}

// warn_user (policy-driven) and notify_user (remote) through the engine.
// Parameters: title, message, severity, dedupe_key; TargetId "all" or a
// session id.
public sealed class UserNotificationAdapter : Enforcement.IEnforcementAdapter
{
    private readonly UserNotificationService _service;

    public UserNotificationAdapter(UserNotificationService service) => _service = service;

    public Enforcement.EnforcementAdapterDescriptor Descriptor { get; } = new(
        "user-notification", "1",
        new HashSet<string> { Enforcement.EnforcementActions.WarnUser, Enforcement.EnforcementActions.NotifyUser },
        new HashSet<string> { Enforcement.EnforcementTargetTypes.UserSession },
        "None in the service; the per-session helper shows the dialog as the signed-in user",
        "Needs a running session helper (KeepSessionHelperForNotifications or a helper-based policy). Locked sessions are not shown anything.",
        Reversible: false,
        VerificationAvailable: true,
        "Sends a user_notification to the helper and waits up to 8 s for its report.",
        "Unavailable session / helper -> failed (attempted only if sent); duplicates and rate limit -> cancelled.");

    public async Task<Enforcement.AdapterOutcome> ExecuteAsync(Enforcement.EnforcementRequest request, CancellationToken ct)
    {
        string P(string key, string fallback) => request.Parameters.TryGetValue(key, out var v) && !string.IsNullOrWhiteSpace(v) ? v : fallback;
        int? session = null;
        if (request.TargetId != "all")
        {
            if (!int.TryParse(request.TargetId, out var sid) || sid <= 0)
                return Enforcement.AdapterOutcome.Reject("invalid_session", "The target must be \"all\" or a user session id.");
            session = sid;
        }
        var delivery = await _service.NotifyAsync(new UserNotificationRequest(
            P("title", "Action blocked by policy"),
            P("message", "Your organization's data protection policy applies to this action."),
            P("severity", UserNotificationSeverities.Warning),
            P("dedupe_key", request.SourceModule + ":" + request.Action + ":" + (request.Policy.ReasonCode ?? request.ReasonCode ?? "") + ":" + request.TargetId),
            session), ct);
        var data = new Dictionary<string, string>
        {
            ["notification_outcome"] = delivery.Outcome,
            ["sessions_tried"] = delivery.SessionsTried.ToString(),
            ["sessions_displayed"] = delivery.SessionsDisplayed.ToString(),
        };
        return delivery.Outcome switch
        {
            UserNotificationOutcomes.Displayed => Enforcement.AdapterOutcome.Success("displayed", delivery.Explanation, verified: true, data),
            UserNotificationOutcomes.Suppressed => new Enforcement.AdapterOutcome(Enforcement.EnforcementStatuses.Cancelled, false, false,
                delivery.Code, delivery.Explanation, delivery.Code, data),
            _ => Enforcement.AdapterOutcome.Fail(delivery.Code, delivery.Explanation, attempted: delivery.SessionsTried > 0, delivery.Code, data),
        };
    }
}

// Production targets: the supervisor's running helpers; lock state from WTS.
public sealed class HelperNotificationTargets : IUserNotificationTargets
{
    // Resolved on first use: the supervisor depends (through the screenshot
    // service) on the enforcement engine, which depends on this.
    private readonly Lazy<SessionHelperSupervisor> _supervisor;
    private readonly IWindowsUserSessions _sessions;

    public HelperNotificationTargets(Func<SessionHelperSupervisor> supervisor, IWindowsUserSessions sessions)
    {
        _supervisor = new Lazy<SessionHelperSupervisor>(supervisor);
        _sessions = sessions;
    }

    public IReadOnlyList<IHelperInstance> RunningHelpers => _supervisor.Value.RunningHelpers;

    public bool? IsLocked(int sessionId)
    {
        try
        {
            return _sessions.Enumerate().FirstOrDefault(s => s.Identity.SessionId == sessionId)?.Locked;
        }
        catch (Exception)
        {
            return null;
        }
    }
}
