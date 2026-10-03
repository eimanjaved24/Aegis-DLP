using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Real named pipes, all inside the test process: the pipe ACL and first-
// instance rule, the peer-identity queries, the service's connection
// (handshake, policy gating, rate limit), the helper client, and the full
// create-pipe -> launch -> verify -> run -> stop path with an in-process
// stand-in for the helper process.
public class SessionHelperIpcTests
{
    private static readonly int CurrentSession = Process.GetCurrentProcess().SessionId;
    private static readonly SecurityIdentifier CurrentUser = WindowsIdentity.GetCurrent().User!;
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    private static readonly HelperPolicy ClipboardOnly = new(true, false, false, 30);
    private static readonly HelperPolicy Everything = new(true, true, true, 30);

    internal sealed class RecordingHandler : ISessionHelperMessageHandler
    {
        public ConcurrentQueue<HelperMessage> Received { get; } = new();
        public ConcurrentQueue<HelperStatus> Statuses { get; } = new();
        public TaskCompletionSource Disconnected { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Func<ClipboardChanged, ISessionHelperChannel, Task>? OnClipboard { get; set; }
        public bool ThrowOnScreen { get; set; }

        public async Task OnClipboardChangedAsync(InteractiveSessionInfo s, ClipboardChanged m, ISessionHelperChannel c, CancellationToken ct)
        {
            Received.Enqueue(m);
            if (OnClipboard is not null) await OnClipboard(m, c);
        }

        public Task OnPasteAttemptedAsync(InteractiveSessionInfo s, PasteAttempted m, CancellationToken ct)
        {
            Received.Enqueue(m);
            return Task.CompletedTask;
        }

        public Task OnScreenTextAsync(InteractiveSessionInfo s, ScreenTextCaptured m, CancellationToken ct)
        {
            if (ThrowOnScreen) throw new InvalidOperationException("detector failed: 4111 1111 1111 1111");
            Received.Enqueue(m);
            return Task.CompletedTask;
        }

        public void OnStatus(InteractiveSessionInfo s, HelperStatus m) => Statuses.Enqueue(m);
        public void OnDisconnected(InteractiveSessionInfo s) => Disconnected.TrySetResult();
    }

    private static async Task<(NamedPipeServerStream Server, NamedPipeClientStream Client)> PipePair()
    {
        var name = "AegisDlpTest." + Guid.NewGuid().ToString("N");
        // Same buffer sizes as SessionHelperPipe.CreateServer: with none,
        // every write would wait for the reader.
        var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 64 * 1024, 64 * 1024);
        var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await Task.WhenAll(server.WaitForConnectionAsync(), client.ConnectAsync(5000));
        return (server, client);
    }

    private static Task Send(Stream s, HelperMessage m) => SessionHelperProtocol.WriteAsync(s, m, default);

    private static async Task<HelperMessage?> ReadFromService(Stream s) =>
        await SessionHelperProtocol.ReadAsync(s, SessionHelperProtocol.Direction.ServiceToHelper, default).WaitAsync(Wait);

    private static async Task Eventually(Func<bool> condition)
    {
        var sw = Stopwatch.StartNew();
        while (!condition())
        {
            if (sw.Elapsed > Wait) throw new TimeoutException("condition not reached");
            await Task.Delay(20);
        }
    }

    // ------------------------------------------------------------------
    // Pipe creation and identity
    // ------------------------------------------------------------------

    [Fact]
    public void PipeNames_AreUnpredictableAndStrictlyValidated()
    {
        var a = SessionHelperPipe.NewPipeName(3);
        var b = SessionHelperPipe.NewPipeName(3);
        Assert.NotEqual(a, b);
        Assert.True(SessionHelperPipe.IsValidPipeName(a));
        Assert.Matches(@"^AegisDlp\.SessionHelper\.3\.[0-9a-f]{32}$", a);

        foreach (var bad in new[] { null, "", "AegisDlp.SessionHelper.3", "AegisDlp.SessionHelper.3.XYZ", a + "\\..\\x", a.ToUpperInvariant(), "other" })
        {
            Assert.False(SessionHelperPipe.IsValidPipeName(bad));
        }
    }

    [Fact]
    public void PipeAcl_SystemAndSessionUserOnly_NetworkDenied_UserCannotCreateInstances()
    {
        var rules = SessionHelperPipe.BuildSecurity(CurrentUser)
            .GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();

        Assert.True(SessionHelperPipe.BuildSecurity(CurrentUser).AreAccessRulesProtected);
        Assert.Equal(3, rules.Count);

        var network = Assert.Single(rules, r => r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.NetworkSid, null)));
        Assert.Equal(AccessControlType.Deny, network.AccessControlType);

        var system = Assert.Single(rules, r => r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)));
        Assert.Equal(AccessControlType.Allow, system.AccessControlType);

        var user = Assert.Single(rules, r => r.IdentityReference.Equals(CurrentUser));
        Assert.Equal(AccessControlType.Allow, user.AccessControlType);
        Assert.False(user.PipeAccessRights.HasFlag(PipeAccessRights.CreateNewInstance));
        Assert.False(user.PipeAccessRights.HasFlag(PipeAccessRights.ChangePermissions));
        Assert.False(user.PipeAccessRights.HasFlag(PipeAccessRights.TakeOwnership));
    }

    [Fact]
    public void CreateServer_RefusesAnExistingName()
    {
        var name = SessionHelperPipe.NewPipeName(CurrentSession);
        using var first = SessionHelperPipe.CreateServer(name, CurrentUser);
        Assert.ThrowsAny<Exception>(() => SessionHelperPipe.CreateServer(name, CurrentUser));
    }

    [Fact]
    public void CreateServer_RejectsInvalidName() =>
        Assert.Throws<ArgumentException>(() => SessionHelperPipe.CreateServer("not-ours", CurrentUser));

    [Fact]
    public async Task PeerIdentity_IsReportedByTheOS()
    {
        var name = SessionHelperPipe.NewPipeName(CurrentSession);
        using var server = SessionHelperPipe.CreateServer(name, CurrentUser);
        using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await Task.WhenAll(server.WaitForConnectionAsync(), client.ConnectAsync(5000));

        Assert.True(SessionHelperPipe.TryGetClientIdentity(server, out var pid, out var session));
        Assert.Equal((Environment.ProcessId, CurrentSession), (pid, session));

        Assert.True(SessionHelperPipe.TryGetServerIdentity(client, out pid, out session));
        Assert.Equal((Environment.ProcessId, CurrentSession), (pid, session));
    }

    // ------------------------------------------------------------------
    // Service-side connection
    // ------------------------------------------------------------------

    private static SessionHelperConnection Connection(Stream server, RecordingHandler handler, HelperPolicy policy,
        int expectedPid = 4242, Func<DateTime>? clock = null, TimeSpan? helloTimeout = null) =>
        new(server, new InteractiveSessionInfo(2, "CORP\\alice"), expectedPid, policy, handler, NullLogger.Instance, clock, helloTimeout);

    [Fact]
    public async Task Handshake_ThenPolicy_ThenGatedDispatch()
    {
        var (server, client) = await PipePair();
        var handler = new RecordingHandler();
        var conn = Connection(server, handler, ClipboardOnly);
        var run = conn.RunAsync(default);

        await Send(client, new HelperHello(4242, 2));
        Assert.Equal(ClipboardOnly, await ReadFromService(client));

        await Send(client, new ClipboardChanged(1, ClipboardContent.Text, "x", false, null));
        await Send(client, new ScreenTextCaptured("screen", false, null)); // screen text is off -> dropped
        await Send(client, new PasteAttempted(1, "slack.exe", false));
        await Eventually(() => handler.Received.Count == 2);

        Assert.IsType<ClipboardChanged>(handler.Received.ElementAt(0));
        Assert.IsType<PasteAttempted>(handler.Received.ElementAt(1));

        client.Dispose();
        await run.WaitAsync(Wait);
        Assert.True(handler.Disconnected.Task.IsCompleted);
    }

    [Fact]
    public async Task PolicyUpdate_IsPushed_AndChangesGating()
    {
        var (server, client) = await PipePair();
        var handler = new RecordingHandler();
        var conn = Connection(server, handler, Everything);
        var run = conn.RunAsync(default);
        await Send(client, new HelperHello(4242, 2));
        await ReadFromService(client);

        await conn.UpdatePolicyAsync(HelperPolicy.AllOff, default);
        Assert.Equal(HelperPolicy.AllOff, await ReadFromService(client));

        await Send(client, new ClipboardChanged(1, ClipboardContent.Text, "x", false, null));
        await Send(client, new ScreenTextCaptured("screen", false, null));
        await Send(client, new HelperStatus(false, false, false, null)); // a marker that always goes through
        await Eventually(() => handler.Statuses.Count == 1);
        Assert.Empty(handler.Received); // nothing scanned once the policy is off

        client.Dispose();
        await run.WaitAsync(Wait);
    }

    [Theory]
    [InlineData(9999, 2)] // wrong process id
    [InlineData(4242, 7)] // wrong session
    public async Task Hello_FromAnotherIdentity_IsRejected(int pid, int session)
    {
        var (server, client) = await PipePair();
        var run = Connection(server, new RecordingHandler(), Everything).RunAsync(default);
        await Send(client, new HelperHello(pid, session));
        var ex = await Assert.ThrowsAsync<SessionHelperProtocolException>(() => run.WaitAsync(Wait));
        Assert.Contains("identity", ex.Message);
        client.Dispose();
    }

    [Fact]
    public async Task FirstMessageMustBeHello()
    {
        var (server, client) = await PipePair();
        var handler = new RecordingHandler();
        var run = Connection(server, handler, Everything).RunAsync(default);
        await Send(client, new ClipboardChanged(1, ClipboardContent.Text, "x", false, null));
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => run.WaitAsync(Wait));
        Assert.Empty(handler.Received);
        client.Dispose();
    }

    [Fact]
    public async Task NoHello_TimesOut()
    {
        var (server, client) = await PipePair();
        var run = Connection(server, new RecordingHandler(), Everything, helloTimeout: TimeSpan.FromMilliseconds(200)).RunAsync(default);
        var ex = await Assert.ThrowsAsync<SessionHelperProtocolException>(() => run.WaitAsync(Wait));
        Assert.Contains("hello", ex.Message);
        client.Dispose();
    }

    [Fact]
    public async Task DuplicateHello_IsAViolation()
    {
        var (server, client) = await PipePair();
        var run = Connection(server, new RecordingHandler(), Everything).RunAsync(default);
        await Send(client, new HelperHello(4242, 2));
        await ReadFromService(client);
        await Send(client, new HelperHello(4242, 2));
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => run.WaitAsync(Wait));
        client.Dispose();
    }

    [Fact]
    public async Task Garbage_IsAViolation()
    {
        var (server, client) = await PipePair();
        var run = Connection(server, new RecordingHandler(), Everything).RunAsync(default);
        await client.WriteAsync(new byte[] { 5, 0, 0, 0, (byte)'h', (byte)'e', (byte)'l', (byte)'l', (byte)'o' });
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => run.WaitAsync(Wait));
        client.Dispose();
    }

    [Fact]
    public async Task Flooding_IsAViolation()
    {
        var (server, client) = await PipePair();
        var frozen = DateTime.UtcNow;
        var run = Connection(server, new RecordingHandler(), Everything, clock: () => frozen).RunAsync(default);
        await Send(client, new HelperHello(4242, 2));
        await ReadFromService(client);

        // Flood from another task: once the service stops reading, writes
        // block until the pipe is closed -- as PipeHelperInstance does on
        // any violation.
        var flood = Task.Run(async () =>
        {
            try
            {
                for (var i = 0; i < SessionHelperConnection.BurstMessages + 5; i++)
                {
                    await Send(client, new HelperStatus(true, false, false, null));
                }
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException)
            {
                // the service hung up mid-flood
            }
        });

        var ex = await Assert.ThrowsAsync<SessionHelperProtocolException>(() => run.WaitAsync(Wait));
        server.Dispose();
        await flood.WaitAsync(Wait);
        Assert.Contains("rate", ex.Message);
        client.Dispose();
    }

    [Fact]
    public async Task HandlerFailure_DoesNotDropTheConnection()
    {
        var (server, client) = await PipePair();
        var handler = new RecordingHandler { ThrowOnScreen = true };
        var run = Connection(server, handler, Everything).RunAsync(default);
        await Send(client, new HelperHello(4242, 2));
        await ReadFromService(client);

        await Send(client, new ScreenTextCaptured("screen", false, null));
        await Send(client, new ClipboardChanged(1, ClipboardContent.Text, "x", false, null));
        await Eventually(() => handler.Received.Count == 1);
        Assert.False(run.IsCompleted);

        client.Dispose();
        await run.WaitAsync(Wait);
    }

    [Fact]
    public async Task Handler_CanAnswerWithAVerdict()
    {
        var (server, client) = await PipePair();
        var handler = new RecordingHandler
        {
            OnClipboard = (m, channel) => channel.SendAsync(new ClipboardVerdict(m.Sequence, true, "card_number", "**** 1111"), default),
        };
        var run = Connection(server, handler, ClipboardOnly).RunAsync(default);
        await Send(client, new HelperHello(4242, 2));
        await ReadFromService(client);

        await Send(client, new ClipboardChanged(77, ClipboardContent.Text, "x", false, null));
        var verdict = Assert.IsType<ClipboardVerdict>(await ReadFromService(client));
        Assert.Equal(77u, verdict.Sequence);

        client.Dispose();
        await run.WaitAsync(Wait);
    }

    [Fact]
    public async Task Send_ToAPeerThatNeverReads_FailsInsteadOfBlocking()
    {
        // Zero-size buffers: nothing is accepted until the peer reads, and
        // this peer never does.
        var name = "AegisDlpTest." + Guid.NewGuid().ToString("N");
        using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await Task.WhenAll(server.WaitForConnectionAsync(), client.ConnectAsync(5000));

        var sw = Stopwatch.StartNew();
        await Assert.ThrowsAsync<IOException>(() =>
            SessionHelperProtocol.WriteWithTimeoutAsync(server, new HelperPolicy(true, true, true, 30), default).WaitAsync(Wait));
        Assert.InRange(sw.Elapsed, SessionHelperProtocol.SendTimeout - TimeSpan.FromSeconds(1), Wait);
    }

    // ------------------------------------------------------------------
    // Helper-side client
    // ------------------------------------------------------------------

    internal sealed class RecordingSensors : IHelperSensors
    {
        public ConcurrentQueue<HelperPolicy> Applied { get; } = new();
        public ConcurrentQueue<ClipboardVerdict> Verdicts { get; } = new();
        public bool Disposed { get; private set; }
        public ISessionHelperChannel? Channel { get; set; }

        public HelperStatus Apply(HelperPolicy policy)
        {
            Applied.Enqueue(policy);
            return new HelperStatus(policy.WatchClipboard, policy.InterceptPaste, policy.CaptureScreenText, null);
        }

        public void OnVerdict(ClipboardVerdict verdict) => Verdicts.Enqueue(verdict);

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }

    private static async Task<HelperMessage?> ReadFromHelper(Stream s) =>
        await SessionHelperProtocol.ReadAsync(s, SessionHelperProtocol.Direction.HelperToService, default).WaitAsync(Wait);

    [Fact]
    public async Task Client_HelloPolicyVerdictShutdown()
    {
        var name = SessionHelperPipe.NewPipeName(CurrentSession);
        using var server = SessionHelperPipe.CreateServer(name, CurrentUser);
        var sensors = new RecordingSensors();
        var run = SessionHelperClient.RunAsync(name, CurrentSession, ch => { sensors.Channel = ch; return sensors; }, default);

        await server.WaitForConnectionAsync().WaitAsync(Wait);
        var hello = Assert.IsType<HelperHello>(await ReadFromHelper(server));
        Assert.Equal((Environment.ProcessId, CurrentSession), (hello.ProcessId, hello.SessionId));
        Assert.Empty(sensors.Applied); // nothing runs before the service says so

        await Send(server, Everything);
        var status = Assert.IsType<HelperStatus>(await ReadFromHelper(server));
        Assert.True(status.PasteHookInstalled);

        await Send(server, new ClipboardVerdict(3, false, null, null));
        await Send(server, new HelperShutdown());

        Assert.Equal(SessionHelperExitCodes.Normal, await run.WaitAsync(Wait));
        Assert.Single(sensors.Verdicts);
        Assert.Equal(HelperPolicy.AllOff, sensors.Applied.Last()); // stopped on the way out
        Assert.True(sensors.Disposed);
    }

    [Fact]
    public async Task Client_RefusesAServerInTheWrongSession()
    {
        var name = SessionHelperPipe.NewPipeName(CurrentSession);
        using var server = SessionHelperPipe.CreateServer(name, CurrentUser);
        var sensorsCreated = false;
        var run = SessionHelperClient.RunAsync(name, expectedServerSessionId: CurrentSession + 1000,
            _ => { sensorsCreated = true; return new RecordingSensors(); }, default);

        await server.WaitForConnectionAsync().WaitAsync(Wait);
        Assert.Equal(SessionHelperExitCodes.UntrustedServer, await run.WaitAsync(Wait));
        Assert.False(sensorsCreated);
        Assert.Null(await ReadFromHelper(server)); // no hello was ever sent
    }

    [Fact]
    public async Task Client_ServiceDisappears_StopsSensors()
    {
        var name = SessionHelperPipe.NewPipeName(CurrentSession);
        var server = SessionHelperPipe.CreateServer(name, CurrentUser);
        var sensors = new RecordingSensors();
        var run = SessionHelperClient.RunAsync(name, CurrentSession, _ => sensors, default);

        await server.WaitForConnectionAsync().WaitAsync(Wait);
        await ReadFromHelper(server);
        await Send(server, Everything);
        await ReadFromHelper(server);

        server.Dispose(); // service crashed / stopped
        Assert.Equal(SessionHelperExitCodes.Normal, await run.WaitAsync(Wait));
        Assert.Equal(HelperPolicy.AllOff, sensors.Applied.Last());
        Assert.True(sensors.Disposed);
    }

    [Fact]
    public async Task Client_ProtocolGarbage_StopsSensors()
    {
        var name = SessionHelperPipe.NewPipeName(CurrentSession);
        using var server = SessionHelperPipe.CreateServer(name, CurrentUser);
        var sensors = new RecordingSensors();
        var run = SessionHelperClient.RunAsync(name, CurrentSession, _ => sensors, default);

        await server.WaitForConnectionAsync().WaitAsync(Wait);
        await ReadFromHelper(server);
        await Send(server, Everything);
        await ReadFromHelper(server);
        await server.WriteAsync(new byte[] { 3, 0, 0, 0, (byte)'{', (byte)'x', (byte)'}' });

        Assert.Equal(SessionHelperExitCodes.ProtocolError, await run.WaitAsync(Wait));
        Assert.Equal(HelperPolicy.AllOff, sensors.Applied.Last());
    }

    [Fact]
    public async Task Client_SessionEnding_SaysSoStopsSensorsAndExits()
    {
        var name = SessionHelperPipe.NewPipeName(CurrentSession);
        using var server = SessionHelperPipe.CreateServer(name, CurrentUser);
        var sensors = new RecordingSensors();
        var ending = new TaskCompletionSource();
        var run = SessionHelperClient.RunAsync(name, CurrentSession, _ => sensors, default, sessionEnding: ending.Task);

        await server.WaitForConnectionAsync().WaitAsync(Wait);
        await ReadFromHelper(server);
        await Send(server, Everything);
        await ReadFromHelper(server);

        ending.SetResult(); // Windows: WM_QUERYENDSESSION
        Assert.IsType<SessionEnding>(await ReadFromHelper(server));
        Assert.Equal(SessionHelperExitCodes.Normal, await run.WaitAsync(Wait));
        Assert.Null(await ReadFromHelper(server)); // then the pipe closes
        Assert.Equal(HelperPolicy.AllOff, sensors.Applied.Last());
    }

    [Fact]
    public async Task Connection_RecordsSessionEnding()
    {
        var (server, client) = await PipePair();
        using (server)
        using (client)
        {
            var handler = new RecordingHandler();
            var connection = Connection(server, handler, ClipboardOnly);
            var run = connection.RunAsync(default);

            await Send(client, new HelperHello(4242, 2));
            await ReadFromService(client);
            Assert.False(connection.SessionEndingReported);

            await Send(client, new SessionEnding());
            client.Dispose();
            await run.WaitAsync(Wait);
            Assert.True(connection.SessionEndingReported);
        }
    }

    [Fact]
    public void HelperWindow_ReportsTheSessionEnding()
    {
        using var window = HelperMessageWindow.TryCreate(out var error);
        Assert.True(window is not null, error);
        Assert.False(window!.SessionEnding.IsCompleted);

        // WM_ENDSESSION with wParam=FALSE means the logoff was cancelled.
        HelperMessageWindow.SendMessageW(window.Handle, HelperMessageWindow.WM_ENDSESSION, IntPtr.Zero, IntPtr.Zero);
        Assert.False(window.SessionEnding.IsCompleted);

        const long ENDSESSION_LOGOFF = 0x80000000;
        var answer = HelperMessageWindow.SendMessageW(window.Handle, HelperMessageWindow.WM_QUERYENDSESSION, IntPtr.Zero, new IntPtr(ENDSESSION_LOGOFF));
        Assert.Equal(new IntPtr(1), answer); // never blocks the logoff
        Assert.True(window.SessionEnding.IsCompleted);
    }

    [Fact]
    public void HelperWindow_DisposesCleanly()
    {
        var window = HelperMessageWindow.TryCreate(out _)!;
        var handle = window.Handle;
        window.Dispose();
        Assert.False(IsWindow(handle));
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool IsWindow(IntPtr hwnd);

    [Fact]
    public async Task Client_BadArgumentsAndMissingPipe()
    {
        Assert.Equal(SessionHelperExitCodes.BadArguments,
            await SessionHelperClient.RunAsync("..\\evil", 0, _ => new RecordingSensors(), default));
        Assert.Equal(SessionHelperExitCodes.ConnectFailed,
            await SessionHelperClient.RunAsync(SessionHelperPipe.NewPipeName(1), 0, _ => new RecordingSensors(), default,
                connectTimeout: TimeSpan.FromMilliseconds(200)));
    }

    // The real executable in helper mode, as a separate process: the test
    // serves the pipe from a user session, not Session 0, so the helper must
    // refuse it (UntrustedServer) without ever sending hello -- and must not
    // turn into the full agent on the way.
    [Fact]
    public async Task RealHelperProcess_RefusesAServerOutsideSessionZero()
    {
        var exe = Path.Combine(AppContext.BaseDirectory, "EndpointDlp.Agent.exe");
        Assert.True(File.Exists(exe), exe);

        var name = SessionHelperPipe.NewPipeName(CurrentSession);
        using var server = SessionHelperPipe.CreateServer(name, CurrentUser);
        using var helper = Process.Start(new ProcessStartInfo(exe)
        {
            ArgumentList = { InteractiveSessionLauncher.SessionHelperArgument, name },
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!;

        try
        {
            await server.WaitForConnectionAsync().WaitAsync(TimeSpan.FromSeconds(30));
            Assert.True(SessionHelperPipe.TryGetClientIdentity(server, out var pid, out _));
            Assert.Equal(helper.Id, pid);

            await helper.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
            Assert.Equal(SessionHelperExitCodes.UntrustedServer, helper.ExitCode);
            Assert.Null(await ReadFromHelper(server));
            Assert.Equal("", await helper.StandardOutput.ReadToEndAsync()); // no agent host started
        }
        finally
        {
            if (!helper.HasExited) helper.Kill();
        }
    }

    [Fact]
    public void HelperInvocation_IsStrict()
    {
        var name = SessionHelperPipe.NewPipeName(1);
        Assert.True(InteractiveSessionLauncher.IsSessionHelperInvocation(new[] { InteractiveSessionLauncher.SessionHelperArgument, name }));
        Assert.False(InteractiveSessionLauncher.IsSessionHelperInvocation(new[] { InteractiveSessionLauncher.SessionHelperArgument }));
        Assert.False(InteractiveSessionLauncher.IsSessionHelperInvocation(new[] { InteractiveSessionLauncher.SessionHelperArgument, "x" }));
        Assert.False(InteractiveSessionLauncher.IsSessionHelperInvocation(new[] { InteractiveSessionLauncher.SessionHelperArgument, name, "--more" }));
        Assert.False(InteractiveSessionLauncher.IsSessionHelperInvocation(new[] { "--other", name }));
        Assert.False(InteractiveSessionLauncher.IsHelperInvocation(new[] { InteractiveSessionLauncher.SessionHelperArgument, name }));
    }

    // ------------------------------------------------------------------
    // Full service-side instance with an in-process "helper process"
    // ------------------------------------------------------------------

    private sealed class InProcessLauncher : ISessionHelperProcessLauncher
    {
        public int ReportedProcessId { get; set; } = Environment.ProcessId;
        public RecordingSensors Sensors { get; } = new();
        public Fake? Last { get; private set; }
        public bool FailLaunch { get; set; }
        public TaskCompletionSource SessionEnding { get; } = new();

        public SecurityIdentifier? GetSessionUserSid(int sessionId, out string? error)
        {
            error = null;
            return CurrentUser;
        }

        public ILaunchedHelperProcess? Launch(int sessionId, string pipeName, out string? error)
        {
            error = FailLaunch ? "simulated failure" : null;
            if (FailLaunch) return null;
            var cts = new CancellationTokenSource();
            var run = SessionHelperClient.RunAsync(pipeName, CurrentSession, _ => Sensors, cts.Token, sessionEnding: SessionEnding.Task);
            return Last = new Fake(ReportedProcessId, run, cts);
        }

        public sealed class Fake : ILaunchedHelperProcess
        {
            private readonly CancellationTokenSource _cts;

            public Fake(int pid, Task<int> run, CancellationTokenSource cts)
            {
                ProcessId = pid;
                Run = run;
                _cts = cts;
            }

            public Task<int> Run { get; }
            public int ProcessId { get; }
            public bool Terminated { get; private set; }
            public bool HasExited => Run.IsCompleted;
            public int? ExitCode => Run.IsCompletedSuccessfully ? Run.Result : null;

            public void Terminate()
            {
                Terminated = true;
                _cts.Cancel();
            }

            public void Dispose() { }
        }
    }

    private static InteractiveSessionInfo ThisSession => new(CurrentSession, "CORP\\alice");

    [Fact]
    public async Task Instance_ConnectsTheLaunchedHelper_PushesPolicy_AndStopsIt()
    {
        var launcher = new InProcessLauncher();
        var handler = new RecordingHandler();
        var instance = PipeHelperInstance.Start(ThisSession, ClipboardOnly, launcher, handler, NullLogger.Instance);

        await Eventually(() => handler.Statuses.Count == 1);
        Assert.True(handler.Statuses.Single().ClipboardWatching);

        await instance.UpdatePolicyAsync(Everything, default);
        await Eventually(() => handler.Statuses.Count == 2);
        Assert.Equal(Everything, instance.Policy);

        await instance.StopAsync(new CancellationTokenSource(Wait).Token);
        Assert.True(instance.Completion.IsCompleted);
        Assert.Equal(SessionHelperExitCodes.Normal, await launcher.Last!.Run.WaitAsync(Wait));
        Assert.Equal(HelperPolicy.AllOff, launcher.Sensors.Applied.Last());
    }

    [Fact]
    public async Task Instance_RejectsAClientThatIsNotTheLaunchedProcess()
    {
        // The "launched" process reports a different pid than the one that
        // actually connects -- e.g. another process of the same user raced
        // it to the pipe.
        var launcher = new InProcessLauncher { ReportedProcessId = Environment.ProcessId + 100_000 };
        var handler = new RecordingHandler();
        var instance = PipeHelperInstance.Start(ThisSession, Everything, launcher, handler, NullLogger.Instance);

        await instance.Completion.WaitAsync(Wait);
        Assert.Empty(handler.Statuses);
        Assert.True(launcher.Last!.Terminated);
    }

    [Fact]
    public async Task Instance_LaunchFailure_CompletesWithoutThrowing()
    {
        var instance = PipeHelperInstance.Start(ThisSession, Everything, new InProcessLauncher { FailLaunch = true },
            new RecordingHandler(), NullLogger.Instance);
        await instance.Completion.WaitAsync(Wait);
    }

    [Fact]
    public async Task Instance_HelperExits_CompletesAndCleansUp()
    {
        var launcher = new InProcessLauncher();
        var handler = new RecordingHandler();
        var instance = PipeHelperInstance.Start(ThisSession, Everything, launcher, handler, NullLogger.Instance);
        await Eventually(() => handler.Statuses.Count == 1);

        launcher.Last!.Terminate(); // helper process dies
        await instance.Completion.WaitAsync(Wait);
        Assert.True(handler.Disconnected.Task.IsCompleted);
        Assert.False(instance.SessionEndingReported); // a crash, as far as the service knows
    }

    [Fact]
    public async Task Instance_HelperExitsForSessionEnd_ReportsIt()
    {
        var launcher = new InProcessLauncher();
        var handler = new RecordingHandler();
        var instance = PipeHelperInstance.Start(ThisSession, ClipboardOnly, launcher, handler, NullLogger.Instance);
        await Eventually(() => handler.Statuses.Count == 1);

        launcher.SessionEnding.SetResult();
        await instance.Completion.WaitAsync(Wait);
        Assert.True(instance.SessionEndingReported);
        Assert.Equal(SessionHelperExitCodes.Normal, await launcher.Last!.Run.WaitAsync(Wait));
    }
}
