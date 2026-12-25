using EndpointDlp.Agent.Options;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// One running helper for one session, from the supervisor's point of view.
public interface IHelperInstance
{
    InteractiveSessionInfo Session { get; }

    // Completes when the helper is gone for any reason (exited, crashed,
    // disconnected, protocol violation, failed to start).
    Task Completion { get; }

    HelperPolicy Policy { get; }

    // The helper reported that its session is ending (logoff/shutdown)
    // before it went. Meaningful once Completion has finished.
    bool SessionEndingReported { get; }

    Task UpdatePolicyAsync(HelperPolicy policy, CancellationToken ct);

    // Shows a user notification in this helper's session (null = no answer:
    // not connected, or no report in time). Default for helpers without it.
    Task<UserNotificationResult?> NotifyAsync(UserNotification notification, TimeSpan timeout, CancellationToken ct) =>
        Task.FromResult<UserNotificationResult?>(null);

    // Asks the helper to shut down, then terminates it if it doesn't.
    // After this returns the helper process is gone.
    Task StopAsync(CancellationToken ct);
}

public interface IHelperInstanceFactory
{
    IHelperInstance Start(InteractiveSessionInfo session, HelperPolicy policy);
}

public interface IInteractiveSessionSource
{
    // Sessions with a logged-on user and an active desktop. Never Session 0.
    IReadOnlyList<InteractiveSessionInfo> GetActiveSessions();
}

// Keeps exactly one helper running in each active interactive session while
// a policy needs one, and none otherwise.
//
//   * Nothing starts merely because the agent starts: with monitor_clipboard,
//     block_sensitive_clipboard, detect_screen_text and the screenshot,
//     user-activity, phishing-URL, browser-upload and webcam policies all off, no helper
//     process exists and no session is even enumerated.
//   * Logon / session switch: a new active session gets a helper on the next
//     tick. Logoff / disconnect: its helper is stopped.
//   * Policy change: pushed to every running helper; all policies off stops
//     every helper (the process exits, so its keyboard hook and any capture
//     go with it -- nothing stale can remain).
//   * Helper failure: restarted with exponential backoff, so a helper that
//     crashes on start can't spin.
//   * Session ending: Windows keeps listing a session as active for a few
//     seconds while it logs off, after its helper has already gone. Two
//     signals mark a session as ending:
//       - The helper's session_ending message before it exits. This is what
//         prevents a relaunch into the closing session. Best effort:
//         Windows can end the helper before it gets to say so.
//       - Windows itself (SessionLogoffNotifications, from the SCM): trusted
//         but late (measured ~13 s after the helper exited, after the
//         restart backoff), so it is a backstop: it stops a helper that was
//         relaunched because session_ending was lost.
//     Known remaining race: if session_ending is lost, one relaunch can
//     happen before either the Windows report or the session leaving the
//     active list stops it -- no earlier reliable signal exists here.
//     An ending session (same user) gets no new helper while it is still
//     listed, for at most SessionEndingGrace. Past that, a session that is
//     somehow still active gets its helper back -- a helper (or anything
//     that took it over) can't use session_ending to keep monitoring off
//     longer than the restart backoff already allows.
//   * Service stop: every helper is stopped.
// Logon/session changes are found by polling (a few seconds' latency is
// acceptable); only logoff reports arrive as SCM notifications, via
// SessionAwareWindowsServiceLifetime, and they wake the poll early.
public sealed class SessionHelperSupervisor : BackgroundService
{
    public static readonly TimeSpan MinBackoff = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(5);

    // A helper that ran at least this long before ending counts as having
    // worked; its next restart starts from MinBackoff again.
    public static readonly TimeSpan HealthyRunTime = TimeSpan.FromMinutes(1);

    // How long a session whose helper reported session_ending is left
    // without one while it is still listed as active. A real logoff drops it
    // from the list well within this.
    public static readonly TimeSpan SessionEndingGrace = TimeSpan.FromSeconds(60);

    private readonly ClipboardPolicyState _clipboardPolicy;
    private readonly ScreenTextPolicyState _screenPolicy;
    private readonly IInteractiveSessionSource _sessions;
    private readonly IHelperInstanceFactory _factory;
    private readonly IOptionsMonitor<AgentOptions> _options;
    private readonly ILogger<SessionHelperSupervisor> _logger;

    private readonly Dictionary<int, (IHelperInstance Instance, DateTime StartedAt)> _running = new();
    private readonly Dictionary<int, (int Failures, DateTime NextAttempt)> _backoff = new();
    // UserName null: Windows reported the logoff before a user was known
    // for it here; matches whoever is listed under that id.
    private readonly Dictionary<int, (string? UserName, DateTime Until)> _ending = new();
    private readonly SessionLogoffNotifications? _logoffs;
    private readonly SemaphoreSlim _wake = new(0);
    private readonly ScreenshotPolicyState? _screenshotPolicy;
    private readonly Action<InteractiveSessionInfo>? _onHelperFailed;
    private readonly UserActivityPolicyState? _userActivityPolicy;
    private readonly BrowserSensingPolicyState? _browserPolicy;
    private readonly WebcamSessionGate? _webcam;
    private readonly ClipboardLockdownState? _lockdown;

    internal Func<DateTime> UtcNow { get; set; } = () => DateTime.UtcNow;

    public SessionHelperSupervisor(
        ClipboardPolicyState clipboardPolicy,
        ScreenTextPolicyState screenPolicy,
        IInteractiveSessionSource sessions,
        IHelperInstanceFactory factory,
        IOptionsMonitor<AgentOptions> options,
        ILogger<SessionHelperSupervisor> logger,
        SessionLogoffNotifications? logoffs = null,
        ScreenshotPolicyState? screenshotPolicy = null,
        // Called when a helper ends unexpectedly (not a session ending) --
        // screenshot security reports blocking that is not in effect.
        Action<InteractiveSessionInfo>? onHelperFailed = null,
        // monitor_user_activity: idle / foreground sensing in the helper.
        UserActivityPolicyState? userActivityPolicy = null,
        // detect_phishing_url / monitor_browser_uploads: browser sensing in the helper.
        BrowserSensingPolicyState? browserPolicy = null,
        // monitor_webcam: which session, if any, may use the camera.
        WebcamSessionGate? webcam = null,
        // disable_clipboard: a timed paste lockdown for every session.
        ClipboardLockdownState? lockdown = null)
    {
        _lockdown = lockdown;
        if (_lockdown is not null)
        {
            _lockdown.Changed += () => _wake.Release(); // apply a lockdown without waiting for the poll
        }
        _webcam = webcam;
        if (_webcam is not null)
        {
            _webcam.Changed += () => _wake.Release(); // a lock stops the camera without waiting for the poll
        }
        _browserPolicy = browserPolicy;
        _userActivityPolicy = userActivityPolicy;
        _logoffs = logoffs;
        _screenshotPolicy = screenshotPolicy;
        _onHelperFailed = onHelperFailed;
        if (_logoffs is not null)
        {
            _logoffs.Reported += () => _wake.Release();
        }
        _clipboardPolicy = clipboardPolicy;
        _screenPolicy = screenPolicy;
        _sessions = sessions;
        _factory = factory;
        _options = options;
        _logger = logger;
    }

    internal IReadOnlyCollection<int> RunningSessions => _running.Keys;

    // Thread-safe view of the running helpers for other services (user
    // notifications); refreshed after every tick and stop.
    private IHelperInstance[] _published = Array.Empty<IHelperInstance>();
    public IReadOnlyList<IHelperInstance> RunningHelpers => Volatile.Read(ref _published);
    private void Publish() => Volatile.Write(ref _published, _running.Values.Select(v => v.Instance).ToArray());

    public HelperPolicy CurrentHelperPolicy()
    {
        var clipboard = _clipboardPolicy.Current;
        return new HelperPolicy(
            WatchClipboard: clipboard.MonitoringActive,
            InterceptPaste: clipboard.BlockingActive,
            CaptureScreenText: _screenPolicy.Enabled,
            ScreenIntervalSeconds: Math.Clamp(_options.CurrentValue.ScreenTextIntervalSeconds, 5, 86_400),
            Paste: clipboard.BlockingActive ? clipboard.EffectiveSettings.ToHelperPastePolicy() : null,
            Screenshot: _screenshotPolicy?.Current.ToHelperPolicy(),
            UserActivity: _userActivityPolicy?.Current.HelperPolicy,
            Browser: _browserPolicy?.ToHelperPolicy(_options.CurrentValue.PhishingUrlPollIntervalSeconds),
            PasteLockdown: _lockdown?.IsActive(new DateTimeOffset(DateTime.SpecifyKind(UtcNow(), DateTimeKind.Utc))) == true);
    }

    // The same for every session, except the webcam part: at most one session
    // may use the camera.
    private HelperPolicy PolicyFor(HelperPolicy common, InteractiveSessionInfo session) =>
        _webcam is { PolicyActive: true } ? common with { Webcam = _webcam.HelperPolicyFor(session) } : common;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "Session helper supervisor starting (no helper runs unless a clipboard, screen-text, screenshot, user-activity, phishing-URL, browser-upload or webcam policy is enabled).");

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    await TickAsync(stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "[HELPER] Supervisor tick failed; retrying next cycle.");
                }

                try
                {
                    // Woken early by a logoff report.
                    await _wake.WaitAsync(TimeSpan.FromSeconds(Math.Max(1, _options.CurrentValue.SessionHelperPollIntervalSeconds)), stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        finally
        {
            await StopAllAsync("agent stopping");
        }
    }

    internal async Task TickAsync(CancellationToken ct)
    {
        try
        {
            await TickCoreAsync(ct);
        }
        finally
        {
            Publish();
        }
    }

    private async Task TickCoreAsync(CancellationToken ct)
    {
        var policy = CurrentHelperPolicy();
        // KeepSessionHelperForNotifications: also run helpers (with every
        // sensor off) so user warnings can be shown without any of the
        // helper-based policies; off by default.
        var wanted = policy.WatchClipboard || policy.CaptureScreenText || policy.Screenshot is not null || policy.UserActivity is not null
            || policy.Browser is not null
            || _webcam is { PolicyActive: true }
            || policy.PasteLockdown
            || _options.CurrentValue.KeepSessionHelperForNotifications;
        var now = UtcNow();

        while (_logoffs?.TryTake(out var loggedOff) == true)
        {
            string? user = _running.TryGetValue(loggedOff, out var entry) ? entry.Instance.Session.UserName : null;
            await StopOneAsync(loggedOff, "Windows reports the session logged off");
            _backoff.Remove(loggedOff);
            if (wanted)
            {
                _ending[loggedOff] = (user, now + SessionEndingGrace);
            }
        }

        if (!wanted)
        {
            if (_running.Count > 0)
            {
                await StopAllAsync("no policy that needs a helper is enabled");
            }
            _backoff.Clear();
            _ending.Clear();
            return;
        }

        var active = _sessions.GetActiveSessions()
            .Where(s => s.SessionId > 0)
            .GroupBy(s => s.SessionId)
            .ToDictionary(g => g.Key, g => g.First());

        foreach (var (sessionId, (instance, startedAt)) in _running.ToList())
        {
            if (!active.TryGetValue(sessionId, out var session) || session.UserName != instance.Session.UserName)
            {
                // Logged off, disconnected, or a different user now owns the id.
                await StopOneAsync(sessionId, "session is no longer active");
                _backoff.Remove(sessionId);
                continue;
            }

            if (instance.Completion.IsCompleted)
            {
                _running.Remove(sessionId);
                if (instance.SessionEndingReported)
                {
                    _ending[sessionId] = (instance.Session.UserName, now + SessionEndingGrace);
                    _backoff.Remove(sessionId);
                    _logger.LogInformation("[HELPER] Session {Session}: helper exited because the session is ending; not restarting it.", sessionId);
                    continue;
                }
                var healthy = now - startedAt >= HealthyRunTime;
                var failures = healthy ? 1 : (_backoff.TryGetValue(sessionId, out var b) ? b.Failures + 1 : 1);
                var delay = BackoffFor(failures);
                _backoff[sessionId] = (failures, now + delay);
                _logger.LogWarning("[HELPER] Session {Session}: helper ended; restarting in {Delay}.", sessionId, delay);
                try
                {
                    _onHelperFailed?.Invoke(instance.Session);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning("[HELPER] Session {Session}: helper-failure handler failed ({Error}).", sessionId, ex.GetType().Name);
                }
                continue;
            }

            var own = PolicyFor(policy, session);
            if (instance.Policy != own)
            {
                try
                {
                    await instance.UpdatePolicyAsync(own, ct);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogWarning(ex, "[HELPER] Session {Session}: could not deliver the policy update; restarting the helper.", sessionId);
                    await StopOneAsync(sessionId, "policy update failed");
                }
            }
        }

        foreach (var (sessionId, session) in active)
        {
            if (_running.ContainsKey(sessionId))
            {
                continue;
            }
            if (_backoff.TryGetValue(sessionId, out var b) && now < b.NextAttempt)
            {
                continue;
            }
            if (_ending.TryGetValue(sessionId, out var ending))
            {
                var sameUser = ending.UserName is null || ending.UserName == session.UserName;
                if (sameUser && now < ending.Until)
                {
                    continue;
                }
                _ending.Remove(sessionId);
                if (sameUser)
                {
                    _logger.LogWarning(
                        "[HELPER] Session {Session}: helper reported the session was ending, but it is still active after {Grace}; restarting the helper.",
                        sessionId, SessionEndingGrace);
                }
            }

            _logger.LogInformation("[HELPER] Session {Session}: starting helper.", sessionId);
            _running[sessionId] = (_factory.Start(session, PolicyFor(policy, session)), now);
        }

        foreach (var stale in _backoff.Keys.Where(id => !active.ContainsKey(id)).ToList())
        {
            _backoff.Remove(stale);
        }
        foreach (var gone in _ending.Keys.Where(id => !active.ContainsKey(id)).ToList())
        {
            _ending.Remove(gone); // the session has actually closed
        }
    }

    internal static TimeSpan BackoffFor(int failures)
    {
        var seconds = MinBackoff.TotalSeconds * Math.Pow(2, Math.Max(0, failures - 1));
        return TimeSpan.FromSeconds(Math.Min(seconds, MaxBackoff.TotalSeconds));
    }

    private async Task StopOneAsync(int sessionId, string reason)
    {
        if (!_running.Remove(sessionId, out var entry))
        {
            return;
        }
        _logger.LogInformation("[HELPER] Session {Session}: stopping helper ({Reason}).", sessionId, reason);
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await entry.Instance.StopAsync(cts.Token);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[HELPER] Session {Session}: helper stop did not complete cleanly.", sessionId);
        }
    }

    internal async Task StopAllAsync(string reason)
    {
        try
        {
            await StopAllCoreAsync(reason);
        }
        finally
        {
            Publish();
        }
    }

    private async Task StopAllCoreAsync(string reason)
    {
        foreach (var sessionId in _running.Keys.ToList())
        {
            await StopOneAsync(sessionId, reason);
        }
    }
}
