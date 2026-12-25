using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// Browser upload security, Phase 2: the agent's end of the native-messaging
// path. Serves \\.\pipe\AegisDlp.BrowserBroker to native-messaging hosts
// (EndpointDlp.Agent.exe launched by Chrome / Edge in the user's session --
// see BrowserNativeHost), decides upload attempts with the agent's own
// cached policy and file analysis, and records what the extension did.
//
// Who may connect, in layers:
//   1. ACL: SYSTEM full control; INTERACTIVE logons read/write only (they
//      can't create pipe instances, so they can't squat on the name once
//      the service has created it); NETWORK logons denied.
//   2. First instance: the service creates the first instance at start,
//      failing if anyone else already did.
//   3. Client process: the connecting process's image must be one of
//      AgentOptions.BrowserHostAllowedPaths (default: this executable, which
//      is the native host), and it must be in a user session, not Session 0.
//   4. Extension identity: the host's first message names the extension
//      origin Chrome launched it for; it must be in
//      AgentOptions.BrowserExtensionAllowedIds (the browser itself also
//      enforces the manifest's allowed_origins).
//   5. Files: a path is analyzed only if the client's user can open it --
//      checked while impersonating the pipe client.
// Nothing a host can send asks the agent to do anything but decide an
// attempt or record an outcome.
[SupportedOSPlatform("windows")]
public sealed class BrowserExtensionBroker : BackgroundService
{
    public const string DefaultPipeName = "AegisDlp.BrowserBroker";
    public const string HostVersion = "1.0.0";
    private const int MaxEvaluatesPerMinute = 60;
    private const int MaxConcurrentPerConnection = 4;

    private readonly ILogger<BrowserExtensionBroker> _logger;
    private readonly PolicyStore _policyStore;
    private readonly ConfigStore _configStore;
    private readonly ManagerApiClient _api;
    private readonly BrowserUploadEventQueue _queue;
    private readonly IOptionsMonitor<AgentOptions> _options;
    private readonly BrowserUploadDecisionEngine _engine;
    private readonly BrowserUploadAttemptTracker _tracker;
    private readonly EmailDlp.EmailDlpWebmailChecker? _emailChecker;
    private readonly SemaphoreSlim _analysisSlots = new(2, 2);
    private readonly ConcurrentDictionary<Guid, ConnectionInfo> _connections = new();
    private readonly ConcurrentDictionary<string, BrowserExtensionStatusItem> _seen = new();

    private sealed record ConnectionInfo(BxHostHello Hello, int SessionId);

    // Tests / tools/BrowserBrokerHarness only: runs before each decision, so
    // a test can make the agent slow (real decision timeouts) or count calls.
    internal Func<BxEvaluate, CancellationToken, Task>? BeforeDecideForTests { get; set; }

    public BrowserExtensionBroker(
        ILogger<BrowserExtensionBroker> logger, PolicyStore policyStore, ConfigStore configStore, ManagerApiClient api,
        BrowserUploadEventQueue queue, IOptionsMonitor<AgentOptions> options, Enforcement.IEnforcementEngine? enforcement = null,
        EmailDlp.EmailDlpWebmailChecker? emailChecker = null)
    {
        _emailChecker = emailChecker;
        _logger = logger;
        _policyStore = policyStore;
        _configStore = configStore;
        _api = api;
        _queue = queue;
        _options = options;
        var analyzer = new BrowserUploadFileAnalyzer(BrowserUploadObservationProcessor.LimitsFrom(options.CurrentValue));
        _engine = new BrowserUploadDecisionEngine(analyzer);
        _tracker = new BrowserUploadAttemptTracker(_engine, analyzer, item => _queue.Enqueue(item),
            reportFullPath: options.CurrentValue.BrowserUploadReportFullPath)
        {
            EnforcementEngine = enforcement,
        };
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var opts = _options.CurrentValue;
        if (!opts.BrowserBrokerEnabled)
        {
            _logger.LogInformation("[BROWSER] Browser extension broker disabled by configuration.");
            return;
        }
        var pipeName = string.IsNullOrWhiteSpace(opts.BrowserBrokerPipeName) ? DefaultPipeName : opts.BrowserBrokerPipeName;
        _logger.LogInformation("[BROWSER] Browser extension broker listening on pipe {Pipe} (protocol v{Version}).", pipeName, BrowserExtensionProtocol.Version);

        var housekeeping = Task.Run(() => HousekeepingAsync(stoppingToken), CancellationToken.None);
        var first = true;
        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = BrowserBrokerPipe.CreateServer(pipeName, first, Math.Clamp(opts.BrowserBrokerMaxConnections, 1, 64));
                first = false;
                await server.WaitForConnectionAsync(stoppingToken);
                var accepted = server;
                server = null;
                _ = Task.Run(() => HandleConnectionAsync(accepted, stoppingToken), CancellationToken.None);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (IOException ex) when (first)
            {
                _logger.LogError(ex, "[BROWSER] Could not create the broker pipe (is another process holding the name?). Browser upload enforcement is unavailable.");
                return;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "[BROWSER] Broker accept failed; retrying.");
                await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken).ContinueWith(_ => { });
            }
            finally
            {
                server?.Dispose();
            }
        }
        await housekeeping.ContinueWith(_ => { });
    }

    private async Task HandleConnectionAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        await using var pipeLifetime = pipe;
        var opts = _options.CurrentValue;
        if (!BrowserBrokerPipe.TryVerifyClient(pipe, AllowedHostPaths(opts), out var clientProcessId, out var sessionId, out var why))
        {
            _logger.LogWarning("[BROWSER] Refused a broker client: {Reason}.", why);
            return;
        }

        using var writeLock = new SemaphoreSlim(1, 1);
        async Task Send(BxMessage m)
        {
            await writeLock.WaitAsync(ct);
            try { await BrowserExtensionProtocol.WriteAsync(pipe, m, ct); }
            finally { writeLock.Release(); }
        }

        BxHostHello hello;
        try
        {
            using var helloCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            helloCts.CancelAfter(TimeSpan.FromSeconds(10));
            var frame = await BrowserExtensionProtocol.ReadFrameAsync(pipe, helloCts.Token);
            if (frame is null || BrowserExtensionProtocol.Parse(frame, BrowserExtensionProtocol.Sender.Host) is not BxHostHello h)
            {
                _logger.LogWarning("[BROWSER] Broker client did not start with host_hello; dropped.");
                return;
            }
            hello = h;
        }
        catch (Exception ex) when (ex is BrowserExtensionProtocolException or OperationCanceledException or IOException)
        {
            if (ex is BrowserExtensionProtocolException { Message: "unsupported_version" })
            {
                await Send(new BxError(null, "unsupported_version", $"this agent speaks protocol v{BrowserExtensionProtocol.Version}")).ContinueWith(_ => { });
            }
            _logger.LogWarning("[BROWSER] Broker handshake failed: {Reason}.", ex is BrowserExtensionProtocolException p ? p.Message : ex.GetType().Name);
            return;
        }
        var extensionId = hello.ExtensionOrigin["chrome-extension://".Length..^1];
        if (!AllowedExtensionIds(opts).Contains(extensionId))
        {
            _logger.LogWarning("[BROWSER] Refused native host for an extension that is not allowlisted ({Id}).", extensionId);
            return;
        }

        _connections[id] = new ConnectionInfo(hello, sessionId);
        Touch(hello);
        _logger.LogInformation("[BROWSER] {Browser} {BrowserVersion} extension {ExtVersion} connected (session {Session}).",
            hello.Browser, hello.BrowserVersion, hello.ExtensionVersion, sessionId);

        var lastConfig = BxConfig.From(Snapshot());
        await Send(new BxHelloAck(BrowserExtensionProtocol.Version, HostVersion, "connected", lastConfig));

        using var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var configPush = Task.Run(async () =>
        {
            while (!connectionCts.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(5), connectionCts.Token);
                var current = BxConfig.From(Snapshot());
                if (current == lastConfig) continue;
                try
                {
                    await Send(new BxConfigMessage(current));
                    lastConfig = current;
                }
                catch (BrowserExtensionProtocolException ex)
                {
                    _logger.LogError("[BROWSER] Could not push a policy change to the extension: {Reason}.", ex.Message);
                }
            }
        }, CancellationToken.None);

        var recent = new Queue<DateTime>();
        using var inFlight = new SemaphoreSlim(MaxConcurrentPerConnection, MaxConcurrentPerConnection);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                byte[]? frame;
                try
                {
                    frame = await BrowserExtensionProtocol.ReadFrameAsync(pipe, ct);
                }
                catch (BrowserExtensionProtocolException)
                {
                    break; // unframed stream: can't resynchronize
                }
                if (frame is null) break;

                BxMessage message;
                try
                {
                    message = BrowserExtensionProtocol.Parse(frame, BrowserExtensionProtocol.Sender.Host);
                }
                catch (BrowserExtensionProtocolException ex)
                {
                    // The reason is a fixed description, never message content.
                    _logger.LogWarning("[BROWSER] Rejected a message from the extension: {Reason}.", ex.Message);
                    await Send(new BxError(null, ex.Message == "unsupported_version" ? "unsupported_version" : "invalid_message", "message rejected"));
                    continue;
                }
                Touch(hello);

                switch (message)
                {
                    case BxEvaluate ev:
                        var now = DateTime.UtcNow;
                        while (recent.Count > 0 && now - recent.Peek() > TimeSpan.FromMinutes(1)) recent.Dequeue();
                        if (recent.Count >= MaxEvaluatesPerMinute)
                        {
                            await Send(new BxError(ev.Id, "rate_limited", "too many upload checks; try again shortly"));
                            break;
                        }
                        recent.Enqueue(now);
                        if (!await inFlight.WaitAsync(0, ct))
                        {
                            await Send(new BxError(ev.Id, "busy", "too many upload checks in progress"));
                            break;
                        }
                        _ = Task.Run(async () =>
                        {
                            try { await Send(await EvaluateAsync(ev, hello, pipe, ct)); }
                            catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException) { }
                            catch (Exception ex)
                            {
                                _logger.LogError("[BROWSER] Could not answer an upload check ({Type}: {Message}).", ex.GetType().Name, ex.Message);
                            }
                            finally { inFlight.Release(); }
                        }, CancellationToken.None);
                        break;
                    case BxOutcome o:
                        await Send(_tracker.RecordOutcome(o)
                            ? new BxAck(o.Id, "recorded")
                            : new BxError(o.Id, "unknown_attempt", "no pending decision for this attempt"));
                        break;
                    case BxFallbackReport r:
                        _tracker.RecordFallback(r, hello, Snapshot());
                        await Send(new BxAck(r.Id, "recorded"));
                        break;
                    case BxEmailCheck mail:
                        // Shares the upload checks' rate limit: a page cannot flood the scanner.
                        var mailNow = DateTime.UtcNow;
                        while (recent.Count > 0 && mailNow - recent.Peek() > TimeSpan.FromMinutes(1)) recent.Dequeue();
                        if (recent.Count >= MaxEvaluatesPerMinute)
                        {
                            await Send(new BxError(mail.Id, "rate_limited", "too many checks; try again shortly"));
                            break;
                        }
                        recent.Enqueue(mailNow);
                        if (_emailChecker is null)
                        {
                            await Send(new BxError(mail.Id, "agent_unavailable", "email checks are not available"));
                            break;
                        }
                        BxMessage mailReply;
                        try { mailReply = _emailChecker.Check(mail, clientProcessId); }
                        catch (Exception ex)
                        {
                            _logger.LogError("[BROWSER] Could not check a webmail message ({Type}: {Message}).", ex.GetType().Name, ex.Message);
                            mailReply = new BxError(mail.Id, "internal_error", "the email check failed");
                        }
                        await Send(mailReply);
                        break;
                    case BxPing:
                        await Send(new BxPong("connected"));
                        break;
                    default:
                        await Send(new BxError(null, "invalid_message", "unexpected message"));
                        break;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or ObjectDisposedException)
        {
        }
        finally
        {
            connectionCts.Cancel();
            await configPush.ContinueWith(_ => { });
            _connections.TryRemove(id, out var _);
            _logger.LogInformation("[BROWSER] {Browser} extension disconnected.", hello.Browser);
        }
    }

    private async Task<BxMessage> EvaluateAsync(BxEvaluate ev, BxHostHello hello, NamedPipeServerStream pipe, CancellationToken ct)
    {
        var snapshot = Snapshot();
        if (!_tracker.DecisionRequested(ev, hello))
        {
            return new BxError(ev.Id, "invalid_message", "this attempt was already evaluated");
        }
        var budget = TimeSpan.FromMilliseconds(snapshot.Settings.DecisionTimeoutMs);
        if (!await _analysisSlots.WaitAsync(budget, ct))
        {
            _tracker.Abandon(ev.Id);
            return new BxError(ev.Id, "busy", "the agent is busy checking other uploads");
        }
        try
        {
            if (BeforeDecideForTests is { } hook) await hook(ev, ct);
            var decision = await Task.Run(() => _engine.Decide(ev, snapshot, path => UserCanRead(pipe, path)), ct);
            _tracker.DecisionReturned(decision);
            _logger.LogInformation("[BROWSER] Upload attempt via {Mechanism}: {Files} file(s), decision {Decision}, effective {Effective} ({Reasons}).",
                ev.Mechanism, ev.Files.Count, decision.Decision, decision.EffectiveAction, string.Join(",", decision.Message!.Reasons));
            return decision.Message!;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _tracker.Abandon(ev.Id);
            _logger.LogWarning("[BROWSER] Could not decide an upload attempt ({Type}).", ex.GetType().Name);
            return new BxError(ev.Id, "internal_error", "the agent could not check this upload");
        }
        finally
        {
            _analysisSlots.Release();
        }
    }

    // Opens the file while impersonating the browser's user: the agent
    // (SYSTEM) never analyzes a file that user could not read.
    private static bool UserCanRead(NamedPipeServerStream pipe, string path)
    {
        var ok = false;
        try
        {
            pipe.RunAsClient(() =>
            {
                try
                {
                    using var h = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    ok = true;
                }
                catch (Exception)
                {
                    ok = false;
                }
            });
        }
        catch (Exception)
        {
            return false;
        }
        return ok;
    }

    private BrowserUploadPolicySnapshot Snapshot()
    {
        try
        {
            var p = _policyStore.Load();
            return BrowserUploadPolicySnapshot.FromPolicies(p?.Policies, p?.ResolvedHash);
        }
        catch (Exception)
        {
            return BrowserUploadPolicySnapshot.None;
        }
    }

    private void Touch(BxHostHello h)
    {
        var connections = _connections.Values.Count(c => c.Hello.Browser == h.Browser);
        _seen[h.Browser] = new BrowserExtensionStatusItem(h.Browser, h.ExtensionVersion, h.HostVersion, BrowserExtensionProtocol.Version,
            connections > 0 ? "connected" : "disconnected", connections, DateTime.UtcNow.ToString("O"));
    }

    // Outcome sweep every 15 s; extension health to the manager every 60 s.
    private async Task HousekeepingAsync(CancellationToken ct)
    {
        var lastHealth = DateTime.MinValue;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(15), ct);
                _tracker.Sweep();
                if (DateTime.UtcNow - lastHealth >= TimeSpan.FromSeconds(60))
                {
                    lastHealth = DateTime.UtcNow;
                    await ReportHealthAsync(ct);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[BROWSER] Broker housekeeping failed; will retry.");
            }
        }
    }

    private async Task ReportHealthAsync(CancellationToken ct)
    {
        var identity = _configStore.Load();
        if (identity is null) return;
        var snapshot = Snapshot();
        var statuses = _seen.Values.Select(s =>
        {
            var n = _connections.Values.Count(c => c.Hello.Browser == s.Browser);
            return s with { Status = n > 0 ? "connected" : "disconnected", Connections = n };
        }).ToList();
        await _api.UploadBrowserExtensionStatusAsync(identity.ApiToken,
            new BrowserExtensionStatusRequest(snapshot.Active && snapshot.Settings.ExtensionEnforcement, statuses, DateTime.UtcNow.ToString("O")), ct);
    }

    private static IReadOnlyList<string> AllowedHostPaths(AgentOptions o) =>
        o.BrowserHostAllowedPaths is { Length: > 0 } p ? p : new[] { Environment.ProcessPath ?? "" };

    private static IReadOnlySet<string> AllowedExtensionIds(AgentOptions o) =>
        new HashSet<string>(o.BrowserExtensionAllowedIds ?? Array.Empty<string>(), StringComparer.Ordinal);
}

[SupportedOSPlatform("windows")]
public static class BrowserBrokerPipe
{
    public static PipeSecurity BuildSecurity()
    {
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        // Tests run the broker as the developer: let that user own instances.
        var self = WindowsIdentity.GetCurrent().User;
        if (self is not null && !self.IsWellKnown(WellKnownSidType.LocalSystemSid))
        {
            security.AddAccessRule(new PipeAccessRule(self, PipeAccessRights.FullControl, AccessControlType.Allow));
        }
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
        return security;
    }

    public static NamedPipeServerStream CreateServer(string name, bool firstInstance, int maxInstances) =>
        NamedPipeServerStreamAcl.Create(
            name, PipeDirection.InOut, maxInstances, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.WriteThrough | (firstInstance ? PipeOptions.FirstPipeInstance : 0),
            BrowserExtensionProtocol.MaxMessageBytes, BrowserExtensionProtocol.MaxMessageBytes, BuildSecurity());

    public static bool TryVerifyClient(NamedPipeServerStream pipe, IReadOnlyList<string> allowedImages, out int pid, out int sessionId, out string reason)
    {
        sessionId = -1;
        if (!SessionHelperPipe.TryGetClientIdentity(pipe, out pid, out sessionId))
        {
            reason = "client identity unavailable";
            return false;
        }
        if (sessionId == 0 && !AllowSessionZeroForTests)
        {
            reason = "client is in Session 0";
            return false;
        }
        var image = ProcessImagePath(pid);
        if (image is null || !allowedImages.Any(a => string.Equals(Path.GetFullPath(a), Path.GetFullPath(image), StringComparison.OrdinalIgnoreCase)))
        {
            reason = "client process is not the Aegis-DLP native host";
            return false;
        }
        reason = "";
        return true;
    }

    // Only for in-process tests that run without an interactive session.
    internal static bool AllowSessionZeroForTests { get; set; }

    public static string? ProcessImagePath(int pid)
    {
        var h = OpenProcess(0x1000 /* PROCESS_QUERY_LIMITED_INFORMATION */, false, (uint)pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            var size = (uint)sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally
        {
            CloseHandle(h);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref uint size);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}
