using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// What runs inside the helper: the clipboard/paste/screen sensors. Nothing
// may be observed until Apply is called with a policy that allows it, and
// Apply must fully stop whatever the new policy no longer allows.
public interface IHelperSensors : IAsyncDisposable
{
    HelperStatus Apply(HelperPolicy policy);
    void OnVerdict(ClipboardVerdict verdict);
    // block_screenshots: clear a screenshot image from the clipboard.
    void OnScreenshotClipboardAction(ScreenshotClipboardAction action) { }
}

// Sensors for a build without them: never observes anything, and says so.
public sealed class InactiveHelperSensors : IHelperSensors
{
    public HelperStatus Apply(HelperPolicy policy) =>
        new(ClipboardWatching: false, PasteHookInstalled: false, ScreenCaptureActive: false,
            Reason: policy.WatchClipboard || policy.CaptureScreenText || policy.Browser is not null ? "Sensors are not available in this build." : null);

    public void OnVerdict(ClipboardVerdict verdict) { }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

public static class SessionHelperExitCodes
{
    public const int Normal = 0;
    public const int ConnectFailed = 2;
    public const int UntrustedServer = 3;
    public const int ProtocolError = 4;
    public const int WrongSession = 5;
    public const int BadArguments = 6;
}

// The helper's end of the pipe. Connects, checks that the server is in the
// expected session (Session 0 in production -- only services run there),
// says hello, then does only what the service's policy messages allow until
// told to shut down or the pipe closes. The helper never decides policy,
// never uploads, and never writes anything to disk; if the service dies,
// the pipe closes and the helper exits, taking its hook with it.
[SupportedOSPlatform("windows")]
public sealed class SessionHelperClient : ISessionHelperChannel
{
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(10);

    private readonly Stream _stream;
    private readonly SemaphoreSlim _writeLock = new(1, 1);

    private SessionHelperClient(Stream stream) => _stream = stream;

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

    private static async Task ReportNotificationAsync(ISessionHelperChannel client, IUserNotificationPresenter presenter, UserNotification n, CancellationToken ct)
    {
        UserNotificationResult result;
        try
        {
            result = await presenter.ShowAsync(n, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            result = new UserNotificationResult(n.NotificationId, false, UserNotificationFailures.DisplayFailed);
        }
        try
        {
            await client.SendAsync(result, ct);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
        }
    }

    public static async Task<int> RunAsync(
        string pipeName,
        int expectedServerSessionId,
        Func<ISessionHelperChannel, IHelperSensors> createSensors,
        CancellationToken ct,
        TimeSpan? connectTimeout = null,
        Task? sessionEnding = null,
        IUserNotificationPresenter? presenter = null)
    {
        if (!SessionHelperPipe.IsValidPipeName(pipeName))
        {
            return SessionHelperExitCodes.BadArguments;
        }

        await using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(connectTimeout ?? ConnectTimeout);
            await pipe.ConnectAsync(timeout.Token);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or TimeoutException or UnauthorizedAccessException)
        {
            return SessionHelperExitCodes.ConnectFailed;
        }

        if (!SessionHelperPipe.TryGetServerIdentity(pipe, out _, out var serverSession) || serverSession != expectedServerSessionId)
        {
            return SessionHelperExitCodes.UntrustedServer;
        }

        var client = new SessionHelperClient(pipe);
        await using var sensors = createSensors(client);
        try
        {
            using var self = Process.GetCurrentProcess();
            await client.SendAsync(new HelperHello(Environment.ProcessId, self.SessionId), ct);

            Task<HelperMessage?>? pendingRead = null;
            while (!ct.IsCancellationRequested)
            {
                pendingRead ??= SessionHelperProtocol.ReadAsync(pipe, SessionHelperProtocol.Direction.ServiceToHelper, ct);
                if (sessionEnding is not null && !pendingRead.IsCompleted
                    && await Task.WhenAny(pendingRead, sessionEnding) != pendingRead)
                {
                    // Say why before going, so the service doesn't take this
                    // exit for a crash and relaunch into a closing session.
                    try
                    {
                        await client.SendAsync(new SessionEnding(), ct);
                    }
                    catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
                    {
                    }
                    return SessionHelperExitCodes.Normal;
                }

                var message = await pendingRead;
                pendingRead = null;
                switch (message)
                {
                    case null:
                    case HelperShutdown:
                        return SessionHelperExitCodes.Normal;
                    case HelperPolicy policy:
                        await client.SendAsync(sensors.Apply(policy), ct);
                        break;
                    case ClipboardVerdict verdict:
                        sensors.OnVerdict(verdict);
                        break;
                    case ScreenshotClipboardAction action:
                        sensors.OnScreenshotClipboardAction(action);
                        break;
                    case UserNotification notification:
                        // Shown off the read loop (a dialog stays open until
                        // the user closes it); the report is sent once the
                        // dialog is confirmed on screen or known to have failed.
                        _ = ReportNotificationAsync(client, presenter ?? UserNotificationPresenters.Default, notification, ct);
                        break;
                }
            }
            return SessionHelperExitCodes.Normal;
        }
        catch (SessionHelperProtocolException)
        {
            return SessionHelperExitCodes.ProtocolError;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
            return SessionHelperExitCodes.Normal; // service went away
        }
        finally
        {
            // Whatever happened, stop observing before exiting.
            sensors.Apply(HelperPolicy.AllOff);
        }
    }
}

// Entry point for the helper mode of this executable (see Program.cs and
// InteractiveSessionLauncher.SessionHelperArgument). Never becomes the
// agent: no host, no configuration, no manager connection, no local files.
[SupportedOSPlatform("windows")]
public static class SessionHelperHost
{
    public static int Run(string pipeName, Func<ISessionHelperChannel, IHelperSensors>? createSensors = null)
    {
        using (var self = Process.GetCurrentProcess())
        {
            if (self.SessionId == 0)
            {
                return SessionHelperExitCodes.WrongSession; // only meaningful inside a user session
            }
        }

        // The window is both the clipboard listener and how Windows tells
        // the helper its session is ending. Without it the helper still runs
        // and reports honestly that it can't watch anything.
        using var window = HelperMessageWindow.TryCreate(out _);
        // Clipboard and screenshot sensors side by side, sharing the one
        // message window (clipboard listener) and the one keyboard hook.
        createSensors ??= window is null
            ? _ => new InactiveHelperSensors()
            : channel => new CompositeHelperSensors(
                new ClipboardHelperSensors(channel, window),
                new ScreenshotHelperSensors(channel, window),
                new UserActivityHelperSensors(channel),
                new BrowserHelperSensors(channel),
                new WebcamHelperSensors(channel));
        return SessionHelperClient
            .RunAsync(pipeName, expectedServerSessionId: 0, createSensors, CancellationToken.None,
                sessionEnding: window?.SessionEnding)
            .GetAwaiter().GetResult();
    }
}
