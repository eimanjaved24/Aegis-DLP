namespace EndpointDlp.Agent.Services;

// Who a helper connection belongs to. UserName is what WTS reports for the
// session ("DOMAIN\user"); it is attached to events as provenance.
public sealed record InteractiveSessionInfo(int SessionId, string? UserName);

// The service's reactions to what a helper reports. Implementations run the
// real detectors and queue events; they may answer through `channel`.
public interface ISessionHelperMessageHandler
{
    Task OnClipboardChangedAsync(InteractiveSessionInfo session, ClipboardChanged message, ISessionHelperChannel channel, CancellationToken ct);
    Task OnPasteAttemptedAsync(InteractiveSessionInfo session, PasteAttempted message, CancellationToken ct);
    Task OnScreenTextAsync(InteractiveSessionInfo session, ScreenTextCaptured message, CancellationToken ct);
    void OnStatus(InteractiveSessionInfo session, HelperStatus message);
    void OnDisconnected(InteractiveSessionInfo session);

    // Screenshot security (monitor_screenshots / block_screenshots). Default
    // no-ops so handlers without screenshot support need no change.
    Task OnScreenshotShortcutAsync(InteractiveSessionInfo session, ScreenshotShortcutObserved message, CancellationToken ct) =>
        Task.CompletedTask;
    Task OnScreenshotClipboardImageAsync(InteractiveSessionInfo session, ScreenshotClipboardImage message, ISessionHelperChannel channel, CancellationToken ct) =>
        Task.CompletedTask;
    Task OnScreenshotClipboardClearedAsync(InteractiveSessionInfo session, ScreenshotClipboardCleared message, CancellationToken ct) =>
        Task.CompletedTask;

    // monitor_user_activity. Default no-op for handlers without it.
    void OnUserActivitySample(InteractiveSessionInfo session, UserActivitySample message) { }

    // detect_phishing_url / monitor_browser_uploads. Default no-ops likewise.
    void OnBrowserAddress(InteractiveSessionInfo session, BrowserAddressObserved message) { }

    // monitor_webcam. Default no-op likewise.
    void OnWebcamReport(InteractiveSessionInfo session, WebcamReport message) { }

    void OnBrowserFiles(InteractiveSessionInfo session, BrowserFilesSelected message) { }
}

public interface ISessionHelperChannel
{
    Task SendAsync(HelperMessage message, CancellationToken ct);
}

// The service's end of one helper connection, after the pipe-level peer
// check (SessionHelperPipe.TryGetClientIdentity) has already passed.
//
//   * Handshake: the first message must be hello, within HelloTimeout, from
//     exactly the process id and session the service launched.
//   * The service stays authoritative: every message is checked against the
//     policy the service last sent. Clipboard content or screen text that
//     arrives while that capability is off is dropped unscanned -- a helper
//     that is slow to stop (or misbehaving) can never cause a scan the
//     policy doesn't allow.
//   * Rate-limited: a helper flooding the pipe is a protocol violation.
//   * Any violation ends the connection; the supervisor then stops the
//     helper process. Violations are logged by their fixed description only.
public sealed class SessionHelperConnection : ISessionHelperChannel
{
    public static readonly TimeSpan HelloTimeout = TimeSpan.FromSeconds(15);

    // Token bucket: bursts up to BurstMessages, sustained MessagesPerSecond.
    public const int BurstMessages = 50;
    public const double MessagesPerSecond = 20;

    private readonly Stream _stream;
    private readonly InteractiveSessionInfo _session;
    private readonly int _expectedProcessId;
    private readonly ISessionHelperMessageHandler _handler;
    private readonly ILogger _logger;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, TaskCompletionSource<UserNotificationResult>> _notifications = new(StringComparer.Ordinal);
    private readonly Func<DateTime> _utcNow;
    private readonly TimeSpan _helloTimeout;

    private HelperPolicy _policy;
    private bool _sessionEndingReported;
    private double _tokens = BurstMessages;
    private DateTime _lastRefill;

    public SessionHelperConnection(
        Stream stream,
        InteractiveSessionInfo session,
        int expectedProcessId,
        HelperPolicy initialPolicy,
        ISessionHelperMessageHandler handler,
        ILogger logger,
        Func<DateTime>? utcNow = null,
        TimeSpan? helloTimeout = null)
    {
        _stream = stream;
        _session = session;
        _expectedProcessId = expectedProcessId;
        _policy = initialPolicy;
        _handler = handler;
        _logger = logger;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
        _helloTimeout = helloTimeout ?? HelloTimeout;
        _lastRefill = _utcNow();
    }

    public HelperPolicy CurrentPolicy => Volatile.Read(ref _policy);

    // The helper said its session is ending (logoff/shutdown) before it went.
    public bool SessionEndingReported => Volatile.Read(ref _sessionEndingReported);

    // Completes when the helper disconnects cleanly. Throws
    // SessionHelperProtocolException on any violation.
    public async Task RunAsync(CancellationToken ct)
    {
        try
        {
            await HandshakeAsync(ct);
            await SendAsync(CurrentPolicy, ct);

            while (!ct.IsCancellationRequested)
            {
                var message = await SessionHelperProtocol.ReadAsync(_stream, SessionHelperProtocol.Direction.HelperToService, ct);
                if (message is null)
                {
                    return;
                }
                TakeToken();
                try
                {
                    await DispatchAsync(message, ct);
                }
                catch (Exception ex) when (ex is not SessionHelperProtocolException and not OperationCanceledException)
                {
                    // A detector/queue failure is the service's problem, not the
                    // helper's: keep the connection. Type only -- the message
                    // could echo content.
                    _logger.LogWarning("[HELPER] Session {Session}: handling a {Type} message failed ({Error}).",
                        _session.SessionId, message.Type, ex.GetType().Name);
                }
            }
        }
        finally
        {
            _handler.OnDisconnected(_session);
        }
    }

    public async Task UpdatePolicyAsync(HelperPolicy policy, CancellationToken ct)
    {
        Volatile.Write(ref _policy, policy);
        await SendAsync(policy, ct);
    }

    // Sends one notification and waits for the helper's own report of it.
    // Null: no report in time (the outcome is unknown, never "displayed").
    public async Task<UserNotificationResult?> NotifyAsync(UserNotification notification, TimeSpan timeout, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<UserNotificationResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!_notifications.TryAdd(notification.NotificationId, tcs)) return null;
        try
        {
            await SendAsync(notification, ct);
            using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
            wait.CancelAfter(timeout);
            try
            {
                return await tcs.Task.WaitAsync(wait.Token);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                return null;
            }
        }
        finally
        {
            _notifications.TryRemove(notification.NotificationId, out _);
        }
    }

    public async Task SendAsync(HelperMessage message, CancellationToken ct)
    {
        await _writeLock.WaitAsync(ct);
        try
        {
            await SessionHelperProtocol.WriteWithTimeoutAsync(_stream, message, ct);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task HandshakeAsync(CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(_helloTimeout);

        HelperMessage? first;
        try
        {
            first = await SessionHelperProtocol.ReadAsync(_stream, SessionHelperProtocol.Direction.HelperToService, timeout.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new SessionHelperProtocolException("No hello within the handshake timeout.");
        }

        if (first is not HelperHello hello)
        {
            throw new SessionHelperProtocolException("First message was not hello.");
        }
        if (hello.ProcessId != _expectedProcessId || hello.SessionId != _session.SessionId)
        {
            throw new SessionHelperProtocolException("Hello identity does not match the launched helper.");
        }
    }

    private void TakeToken()
    {
        var now = _utcNow();
        _tokens = Math.Min(BurstMessages, _tokens + (now - _lastRefill).TotalSeconds * MessagesPerSecond);
        _lastRefill = now;
        if (_tokens < 1)
        {
            throw new SessionHelperProtocolException("Message rate limit exceeded.");
        }
        _tokens -= 1;
    }

    private Task DispatchAsync(HelperMessage message, CancellationToken ct)
    {
        var policy = CurrentPolicy;
        switch (message)
        {
            case HelperHello:
                throw new SessionHelperProtocolException("Duplicate hello.");

            case ClipboardChanged changed:
                if (!policy.WatchClipboard)
                {
                    _logger.LogDebug("[HELPER] Session {Session}: clipboard report dropped -- clipboard monitoring is off.", _session.SessionId);
                    return Task.CompletedTask;
                }
                return _handler.OnClipboardChangedAsync(_session, changed, this, ct);

            case PasteAttempted paste:
                if (!policy.WatchClipboard)
                {
                    return Task.CompletedTask;
                }
                if (paste.Intercepted && !policy.InterceptPaste)
                {
                    // Normally a race with a policy change still in flight;
                    // recorded as what actually happened (it was blocked).
                    _logger.LogWarning(
                        "[HELPER] Session {Session}: helper intercepted a paste after interception was turned off (policy update still in flight?).",
                        _session.SessionId);
                }
                return _handler.OnPasteAttemptedAsync(_session, paste, ct);

            case ScreenTextCaptured screen:
                if (!policy.CaptureScreenText)
                {
                    _logger.LogDebug("[HELPER] Session {Session}: screen text dropped -- detect_screen_text is off.", _session.SessionId);
                    return Task.CompletedTask;
                }
                return _handler.OnScreenTextAsync(_session, screen, ct);

            case ScreenshotShortcutObserved shortcut:
                if (policy.Screenshot is null)
                {
                    _logger.LogDebug("[HELPER] Session {Session}: screenshot shortcut dropped -- no screenshot policy is enabled.", _session.SessionId);
                    return Task.CompletedTask;
                }
                if (shortcut.Suppressed && !policy.Screenshot.BlockShortcuts.Contains(shortcut.Shortcut))
                {
                    // Normally a policy change still in flight; recorded as what happened.
                    _logger.LogWarning("[HELPER] Session {Session}: helper suppressed a screenshot shortcut that is no longer blocked (policy update in flight?).",
                        _session.SessionId);
                }
                return _handler.OnScreenshotShortcutAsync(_session, shortcut, ct);

            case ScreenshotClipboardImage image:
                if (policy.Screenshot is not { WatchClipboardImages: true })
                {
                    return Task.CompletedTask;
                }
                return _handler.OnScreenshotClipboardImageAsync(_session, image, this, ct);

            case ScreenshotClipboardCleared cleared:
                // Always passed on: it reports an action the service asked for.
                return _handler.OnScreenshotClipboardClearedAsync(_session, cleared, ct);

            case UserActivitySample sample:
                if (policy.UserActivity is null)
                {
                    _logger.LogDebug("[HELPER] Session {Session}: user activity report dropped -- monitor_user_activity is off.", _session.SessionId);
                    return Task.CompletedTask;
                }
                if (!policy.UserActivity.TrackForeground && sample.ForegroundProcessId != 0)
                {
                    sample = sample with { ForegroundProcessId = 0, ForegroundProcess = null };
                }
                if (!policy.UserActivity.TrackIdle && sample.Idle)
                {
                    sample = sample with { Idle = false };
                }
                _handler.OnUserActivitySample(_session, sample);
                return Task.CompletedTask;

            case BrowserAddressObserved address:
                if (policy.Browser is not { ReadAddress: true })
                {
                    _logger.LogDebug("[HELPER] Session {Session}: browser address dropped -- detect_phishing_url is off.", _session.SessionId);
                    return Task.CompletedTask;
                }
                _handler.OnBrowserAddress(_session, address);
                return Task.CompletedTask;

            case BrowserFilesSelected files:
                if (policy.Browser is not { WatchFileDialogs: true })
                {
                    _logger.LogDebug("[HELPER] Session {Session}: browser file selection dropped -- monitor_browser_uploads is off.", _session.SessionId);
                    return Task.CompletedTask;
                }
                _handler.OnBrowserFiles(_session, files);
                return Task.CompletedTask;

            case WebcamReport webcam:
                // "Stopped" is always passed on: it answers the policy part
                // being taken away.
                if (policy.Webcam is null && webcam.Kind != WebcamReport.Stopped)
                {
                    _logger.LogDebug("[HELPER] Session {Session}: webcam report dropped -- monitor_webcam is off for it.", _session.SessionId);
                    return Task.CompletedTask;
                }
                _handler.OnWebcamReport(_session, webcam);
                return Task.CompletedTask;

            case UserNotificationResult shown:
                // Only an answer to a notification this connection sent; an
                // unsolicited one is ignored (it cannot claim anything).
                if (_notifications.TryGetValue(shown.NotificationId, out var waiter)) waiter.TrySetResult(shown);
                return Task.CompletedTask;

            case HelperStatus status:
                _handler.OnStatus(_session, status);
                return Task.CompletedTask;

            case SessionEnding:
                if (!SessionEndingReported)
                {
                    Volatile.Write(ref _sessionEndingReported, true);
                    _logger.LogInformation("[HELPER] Session {Session}: helper reports the session is ending.", _session.SessionId);
                }
                return Task.CompletedTask;

            default:
                throw new SessionHelperProtocolException("Unexpected message type.");
        }
    }
}
