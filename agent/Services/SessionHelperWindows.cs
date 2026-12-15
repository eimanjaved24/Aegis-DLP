using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace EndpointDlp.Agent.Services;

// How the service obtains a helper process for a session: the user SID its
// pipe must admit, and the launch itself. Real implementation below; tests
// substitute an in-process helper.
public interface ISessionHelperProcessLauncher
{
    SecurityIdentifier? GetSessionUserSid(int sessionId, out string? error);
    ILaunchedHelperProcess? Launch(int sessionId, string pipeName, out string? error);
}

public interface ILaunchedHelperProcess : IDisposable
{
    int ProcessId { get; }
    bool HasExited { get; }
    int? ExitCode { get; } // null while running
    void Terminate();
}

[SupportedOSPlatform("windows")]
public sealed class WindowsSessionHelperProcessLauncher : ISessionHelperProcessLauncher
{
    public SecurityIdentifier? GetSessionUserSid(int sessionId, out string? error) =>
        InteractiveSessionLauncher.TryGetSessionUserSid(sessionId, out error);

    public ILaunchedHelperProcess? Launch(int sessionId, string pipeName, out string? error)
    {
        var launched = InteractiveSessionLauncher.TryLaunchSessionHelper(sessionId, pipeName, out error);
        return launched is { } l ? new Launched(l.Process, l.ProcessId) : null;
    }

    private sealed class Launched : ILaunchedHelperProcess
    {
        private readonly SafeProcessHandle _handle;

        public Launched(SafeProcessHandle handle, int processId)
        {
            _handle = handle;
            ProcessId = processId;
        }

        public int ProcessId { get; }
        public bool HasExited => _handle.IsClosed || InteractiveSessionLauncher.HasExited(_handle);
        public int? ExitCode => _handle.IsClosed ? null : InteractiveSessionLauncher.TryGetExitCode(_handle);
        public void Terminate() => InteractiveSessionLauncher.Terminate(_handle);
        public void Dispose() => _handle.Dispose();
    }
}

// Active interactive sessions with a logged-on user, via WTS. Unicode APIs
// so non-ASCII user names survive.
[SupportedOSPlatform("windows")]
public sealed class WindowsInteractiveSessionSource : IInteractiveSessionSource
{
    public IReadOnlyList<InteractiveSessionInfo> GetActiveSessions()
    {
        var result = new List<InteractiveSessionInfo>();
        if (!WTSEnumerateSessionsW(IntPtr.Zero, 0, 1, out var buffer, out var count))
        {
            return result;
        }

        try
        {
            var size = Marshal.SizeOf<WTS_SESSION_INFOW>();
            for (var i = 0; i < count; i++)
            {
                var info = Marshal.PtrToStructure<WTS_SESSION_INFOW>(buffer + i * size);
                if (info.State != WTS_CONNECTSTATE_CLASS.WTSActive || info.SessionId == 0)
                {
                    continue;
                }

                var user = Query(info.SessionId, WTS_INFO_CLASS.WTSUserName);
                if (string.IsNullOrEmpty(user))
                {
                    continue; // logon screen, no user yet
                }
                var domain = Query(info.SessionId, WTS_INFO_CLASS.WTSDomainName);
                result.Add(new InteractiveSessionInfo(info.SessionId, string.IsNullOrEmpty(domain) ? user : $"{domain}\\{user}"));
            }
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
        return result;
    }

    private static string? Query(int sessionId, WTS_INFO_CLASS infoClass)
    {
        if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, infoClass, out var buffer, out _))
        {
            return null;
        }
        try
        {
            return Marshal.PtrToStringUni(buffer);
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    private enum WTS_CONNECTSTATE_CLASS
    {
        WTSActive, WTSConnected, WTSConnectQuery, WTSShadow, WTSDisconnected, WTSIdle, WTSListen, WTSReset, WTSDown, WTSInit,
    }

    private enum WTS_INFO_CLASS
    {
        WTSUserName = 5,
        WTSDomainName = 7,
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WTS_SESSION_INFOW
    {
        public int SessionId;
        public IntPtr pWinStationName;
        public WTS_CONNECTSTATE_CLASS State;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSEnumerateSessionsW(IntPtr hServer, int reserved, int version, out IntPtr ppSessionInfo, out int pCount);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQuerySessionInformationW(IntPtr hServer, int sessionId, WTS_INFO_CLASS infoClass, out IntPtr ppBuffer, out int pBytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pMemory);
}

[SupportedOSPlatform("windows")]
public sealed class PipeHelperInstanceFactory : IHelperInstanceFactory
{
    private readonly ISessionHelperProcessLauncher _launcher;
    private readonly ISessionHelperMessageHandler _handler;
    private readonly ILogger<PipeHelperInstance> _logger;

    public PipeHelperInstanceFactory(ISessionHelperProcessLauncher launcher, ISessionHelperMessageHandler handler, ILogger<PipeHelperInstance> logger)
    {
        _launcher = launcher;
        _handler = handler;
        _logger = logger;
    }

    public IHelperInstance Start(InteractiveSessionInfo session, HelperPolicy policy) =>
        PipeHelperInstance.Start(session, policy, _launcher, _handler, _logger);
}

// Create pipe -> launch helper -> accept exactly that process -> run the
// connection -> on any ending, make sure the process is gone.
[SupportedOSPlatform("windows")]
public sealed class PipeHelperInstance : IHelperInstance
{
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(30);
    public static readonly TimeSpan GracefulStopTimeout = TimeSpan.FromSeconds(3);

    private readonly ISessionHelperProcessLauncher _launcher;
    private readonly ISessionHelperMessageHandler _handler;
    private readonly ILogger _logger;
    private readonly CancellationTokenSource _cts = new();

    private HelperPolicy _policy;
    private SessionHelperConnection? _connection;
    private bool _sessionEndingReported;

    private PipeHelperInstance(
        InteractiveSessionInfo session, HelperPolicy policy, ISessionHelperProcessLauncher launcher,
        ISessionHelperMessageHandler handler, ILogger logger)
    {
        Session = session;
        _policy = policy;
        _launcher = launcher;
        _handler = handler;
        _logger = logger;
        Completion = Task.CompletedTask;
    }

    public static PipeHelperInstance Start(
        InteractiveSessionInfo session, HelperPolicy policy, ISessionHelperProcessLauncher launcher,
        ISessionHelperMessageHandler handler, ILogger logger)
    {
        var instance = new PipeHelperInstance(session, policy, launcher, handler, logger);
        instance.Completion = Task.Run(instance.RunAsync);
        return instance;
    }

    public InteractiveSessionInfo Session { get; }
    public Task Completion { get; private set; }
    public HelperPolicy Policy => Volatile.Read(ref _policy);
    public bool SessionEndingReported => Volatile.Read(ref _sessionEndingReported);

    public async Task UpdatePolicyAsync(HelperPolicy policy, CancellationToken ct)
    {
        Volatile.Write(ref _policy, policy);
        var connection = Volatile.Read(ref _connection);
        if (connection is not null)
        {
            await connection.UpdatePolicyAsync(policy, ct);
        }
    }

    public async Task<UserNotificationResult?> NotifyAsync(UserNotification notification, TimeSpan timeout, CancellationToken ct)
    {
        var connection = Volatile.Read(ref _connection);
        return connection is null ? null : await connection.NotifyAsync(notification, timeout, ct);
    }

    public async Task StopAsync(CancellationToken ct)
    {
        var connection = Volatile.Read(ref _connection);
        if (connection is not null)
        {
            try
            {
                await connection.SendAsync(new HelperShutdown(), ct);
            }
            catch (Exception)
            {
                // Pipe already gone -- the forced path below still applies.
            }
        }

        await Task.WhenAny(Completion, Task.Delay(GracefulStopTimeout, ct));
        _cts.Cancel();
        await Completion.WaitAsync(ct);
    }

    private async Task RunAsync()
    {
        NamedPipeServerStream? server = null;
        ILaunchedHelperProcess? process = null;
        SessionHelperConnection? connection = null;
        var sessionId = Session.SessionId;
        try
        {
            var userSid = _launcher.GetSessionUserSid(sessionId, out var sidError);
            if (userSid is null)
            {
                _logger.LogWarning("[HELPER] Session {Session}: cannot resolve the session user ({Error}); helper not started.", sessionId, sidError);
                return;
            }

            var pipeName = SessionHelperPipe.NewPipeName(sessionId);
            server = SessionHelperPipe.CreateServer(pipeName, userSid);

            process = _launcher.Launch(sessionId, pipeName, out var launchError);
            if (process is null)
            {
                _logger.LogWarning("[HELPER] Session {Session}: helper launch failed ({Error}).", sessionId, launchError);
                return;
            }

            using (var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token))
            {
                connectTimeout.CancelAfter(ConnectTimeout);
                try
                {
                    await server.WaitForConnectionAsync(connectTimeout.Token);
                }
                catch (OperationCanceledException) when (!_cts.IsCancellationRequested)
                {
                    _logger.LogWarning("[HELPER] Session {Session}: helper did not connect within {Timeout}.", sessionId, ConnectTimeout);
                    return;
                }
            }

            if (!SessionHelperPipe.TryGetClientIdentity(server, out var clientPid, out var clientSession)
                || clientPid != process.ProcessId
                || clientSession != sessionId)
            {
                _logger.LogWarning(
                    "[HELPER] Session {Session}: rejected a pipe client that is not the launched helper (pid {ClientPid}, session {ClientSession}).",
                    sessionId, clientPid, clientSession);
                return;
            }

            connection = new SessionHelperConnection(server, Session, process.ProcessId, Policy, _handler, _logger);
            Volatile.Write(ref _connection, connection);
            _logger.LogInformation("[HELPER] Session {Session}: helper connected (pid {Pid}).", sessionId, process.ProcessId);
            await connection.RunAsync(_cts.Token);
            _logger.LogInformation("[HELPER] Session {Session}: helper disconnected.", sessionId);
        }
        catch (SessionHelperProtocolException ex)
        {
            // ex.Message is one of the protocol's fixed descriptions.
            _logger.LogWarning("[HELPER] Session {Session}: protocol violation -- {Reason}. Stopping the helper.", sessionId, ex.Message);
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
        }
        catch (IOException ex)
        {
            _logger.LogInformation("[HELPER] Session {Session}: helper pipe closed ({Error}).", sessionId, ex.GetType().Name);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[HELPER] Session {Session}: helper connection failed.", sessionId);
        }
        finally
        {
            // Set before Completion finishes, so the supervisor sees it when
            // it notices the helper has ended.
            if (connection?.SessionEndingReported == true)
            {
                Volatile.Write(ref _sessionEndingReported, true);
            }
            Volatile.Write(ref _connection, null);
            server?.Dispose();
            if (process is not null)
            {
                if (process.ExitCode is { } code)
                {
                    // Diagnostics: how the helper ended on its own (0 = normal).
                    _logger.LogInformation("[HELPER] Session {Session}: helper process exited (code 0x{Code:X8}).", sessionId, code);
                }
                else if (!process.HasExited)
                {
                    process.Terminate();
                }
                process.Dispose();
            }
        }
    }
}
