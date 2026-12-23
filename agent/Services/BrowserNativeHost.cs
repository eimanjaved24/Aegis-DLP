using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;

namespace EndpointDlp.Agent.Services;

// Browser upload security, Phase 2: the native-messaging host. Chrome and
// Edge start EndpointDlp.Agent.exe with the calling extension's origin as
// the first argument when the Aegis-DLP extension calls
// chrome.runtime.connectNative("com.aegisdlp.browser_host"); the process
// runs as the browser's user, in the user's session, and lives while the
// extension keeps the port open.
//
// It does three things and nothing else:
//   1. relays protocol messages between the extension (stdin/stdout) and
//      the agent service's broker pipe, validating every message in both
//      directions (BrowserExtensionProtocol);
//   2. watches the browser's file-open dialogs in this session (the
//      service, in Session 0, can't) and attaches the selected paths to an
//      evaluate request as hints -- the agent verifies them;
//   3. answers for the agent when it is unreachable (agent_unavailable),
//      so the extension applies its fallback instead of waiting.
// It never decides, never reads file contents, and runs no commands.
//
// Trust settings come only from appsettings.json beside the executable
// (admin-writable in a Program Files install), never from the environment:
//   Agent:BrowserExtensionAllowedIds    extension ids it will serve
//   Agent:BrowserBrokerPipeName         the broker pipe
//   Agent:BrowserBrokerRequireService   the pipe server must be in Session 0
//                                       (default true; tests turn it off in
//                                       their own copy of the host)
[SupportedOSPlatform("windows")]
public static class BrowserNativeHost
{
    private static readonly TimeSpan SelectionTtl = TimeSpan.FromMinutes(3);

    public static bool IsNativeHostInvocation(string[] args) =>
        args.Length >= 1 && BrowserExtensionProtocol.IsExtensionOrigin(args[0]);

    internal sealed record HostSettings(IReadOnlySet<string> AllowedIds, string PipeName, bool RequireService);

    internal static HostSettings LoadSettings(string? baseDirectory = null)
    {
        var ids = new HashSet<string>(new EndpointDlp.Agent.Options.AgentOptions().BrowserExtensionAllowedIds, StringComparer.Ordinal);
        var pipe = BrowserExtensionBroker.DefaultPipeName;
        var requireService = true;
        try
        {
            var path = Path.Combine(baseDirectory ?? AppContext.BaseDirectory, "appsettings.json");
            if (File.Exists(path))
            {
                using var doc = JsonDocument.Parse(File.ReadAllBytes(path), new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true });
                if (doc.RootElement.TryGetProperty("Agent", out var agent))
                {
                    if (agent.TryGetProperty("BrowserExtensionAllowedIds", out var list) && list.ValueKind == JsonValueKind.Array)
                    {
                        ids = list.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!).ToHashSet(StringComparer.Ordinal);
                    }
                    if (agent.TryGetProperty("BrowserBrokerPipeName", out var p) && p.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(p.GetString()))
                    {
                        pipe = p.GetString()!;
                    }
                    if (agent.TryGetProperty("BrowserBrokerRequireService", out var r) && r.ValueKind is JsonValueKind.False)
                    {
                        requireService = false;
                    }
                }
            }
        }
        catch (Exception)
        {
            // Defaults: the most restrictive settings.
        }
        return new HostSettings(ids, pipe, requireService);
    }

    public static async Task<int> RunAsync(string[] args)
    {
        var origin = args[0];
        var settings = LoadSettings();
        var extensionId = origin["chrome-extension://".Length..^1];
        if (!settings.AllowedIds.Contains(extensionId))
        {
            return 2; // not ours: the browser reports the host exited
        }
        var stdin = Console.OpenStandardInput();
        var stdout = Console.OpenStandardOutput();
        var session = new NativeHostSession(origin, settings, stdin, stdout);
        var watcher = new FileDialogWatcher(NullLogger<FileDialogWatcher>.Instance, session.OnDialogSelection, _ => true);
        try
        {
            watcher.Start();
        }
        catch (Exception)
        {
            // No dialog hints (e.g. no UI Automation): uploads are still
            // decided, without a path to analyze.
        }
        try
        {
            await session.RunAsync(CancellationToken.None);
            return 0;
        }
        finally
        {
            try { watcher.Stop(); } catch (Exception) { }
        }
    }
}

// One extension connection. Separated from RunAsync so tests can drive it
// with in-memory streams and a test pipe.
[SupportedOSPlatform("windows")]
internal sealed class NativeHostSession
{
    private readonly string _origin;
    private readonly BrowserNativeHost.HostSettings _settings;
    private readonly Stream _fromExtension;
    private readonly Stream _toExtension;
    private readonly SemaphoreSlim _extensionWrite = new(1, 1);
    private readonly SemaphoreSlim _agentWrite = new(1, 1);
    private readonly ConcurrentQueue<(string Path, DateTime At)> _selections = new();
    private NamedPipeClientStream? _agent;
    private BxHello? _hello;

    public NativeHostSession(string origin, BrowserNativeHost.HostSettings settings, Stream fromExtension, Stream toExtension)
    {
        _origin = origin;
        _settings = settings;
        _fromExtension = fromExtension;
        _toExtension = toExtension;
    }

    public void OnDialogSelection(BrowserFileDialogDetection d)
    {
        if (d.SelectedFilePath is null || !BrowserUploadFileAnalyzer.IsUsablePath(d.SelectedFilePath)) return;
        _selections.Enqueue((d.SelectedFilePath, DateTime.UtcNow));
        while (_selections.Count > 64 && _selections.TryDequeue(out _)) { }
    }

    public async Task RunAsync(CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task? agentReader = null;
        try
        {
            while (!cts.IsCancellationRequested)
            {
                byte[]? frame;
                try
                {
                    frame = await BrowserExtensionProtocol.ReadFrameAsync(_fromExtension, cts.Token);
                }
                catch (BrowserExtensionProtocolException)
                {
                    return; // the browser's framing is broken: exit; the extension reconnects
                }
                if (frame is null) return; // port closed

                BxMessage message;
                try
                {
                    message = BrowserExtensionProtocol.Parse(frame, BrowserExtensionProtocol.Sender.Extension);
                }
                catch (BrowserExtensionProtocolException ex)
                {
                    await ToExtension(new BxError(TryGetId(frame), ex.Message == "unsupported_version" ? "unsupported_version" : "invalid_message",
                        "message rejected by the native host"));
                    continue;
                }

                if (message is BxHello hello)
                {
                    _hello = hello;
                    if (await ConnectAgentAsync(cts.Token))
                    {
                        agentReader = Task.Run(() => PumpAgentAsync(cts.Token), CancellationToken.None);
                    }
                    else
                    {
                        await ToExtension(new BxHelloAck(BrowserExtensionProtocol.Version, BrowserExtensionBroker.HostVersion, "unavailable", null));
                        _ = Task.Run(() => ReconnectLoopAsync(cts.Token), CancellationToken.None);
                    }
                    continue;
                }
                if (_hello is null)
                {
                    await ToExtension(new BxError(null, "invalid_message", "send hello first"));
                    continue;
                }
                if (message is BxEvaluate ev)
                {
                    message = ev with { Candidates = ev.Files.Select(f => CandidatesFor(f.Name)).ToList() };
                }
                if (!await ToAgent(message))
                {
                    await ToExtension(message is BxPing
                        ? new BxPong("unavailable")
                        : new BxError(IdOf(message), "agent_unavailable", "the Aegis-DLP agent is not reachable"));
                }
            }
        }
        finally
        {
            cts.Cancel();
            _agent?.Dispose();
            if (agentReader is not null) await agentReader.ContinueWith(_ => { });
        }
    }

    private List<string> CandidatesFor(string name)
    {
        var cutoff = DateTime.UtcNow - TimeSpan.FromMinutes(3);
        return _selections.ToArray()
            .Where(s => s.At >= cutoff && string.Equals(Path.GetFileName(s.Path), name, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(s => s.At).Select(s => s.Path).Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(BrowserExtensionProtocol.MaxCandidatesPerFile).ToList();
    }

    private async Task<bool> ConnectAgentAsync(CancellationToken ct)
    {
        var pipe = new NamedPipeClientStream(".", _settings.PipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
        try
        {
            await pipe.ConnectAsync(2000, ct);
            if (_settings.RequireService && (!SessionHelperPipe.TryGetServerIdentity(pipe, out _, out var serverSession) || serverSession != 0))
            {
                pipe.Dispose();
                return false; // not the service: never relay to an impostor
            }
            var h = _hello!;
            await BrowserExtensionProtocol.WriteAsync(pipe, new BxHostHello(BrowserExtensionBroker.HostVersion, _origin, h.Browser, h.BrowserVersion, h.ExtensionVersion), ct);
            _agent = pipe;
            return true;
        }
        catch (Exception)
        {
            pipe.Dispose();
            return false;
        }
    }

    private async Task ReconnectLoopAsync(CancellationToken ct)
    {
        var delay = TimeSpan.FromSeconds(2);
        while (!ct.IsCancellationRequested && _agent is null)
        {
            await Task.Delay(delay, ct).ContinueWith(_ => { });
            if (ct.IsCancellationRequested) return;
            if (await ConnectAgentAsync(ct))
            {
                await PumpAgentAsync(ct);
                return;
            }
            delay = TimeSpan.FromSeconds(Math.Min(30, delay.TotalSeconds * 2));
        }
    }

    // Agent -> extension. Every message is validated before it is passed on.
    private async Task PumpAgentAsync(CancellationToken ct)
    {
        var pipe = _agent!;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                var frame = await BrowserExtensionProtocol.ReadFrameAsync(pipe, ct);
                if (frame is null) break;
                BxMessage m;
                try
                {
                    m = BrowserExtensionProtocol.Parse(frame, BrowserExtensionProtocol.Sender.Agent);
                }
                catch (BrowserExtensionProtocolException)
                {
                    continue;
                }
                await ToExtension(m);
            }
        }
        catch (Exception)
        {
        }
        if (ReferenceEquals(_agent, pipe))
        {
            _agent = null;
            pipe.Dispose();
            if (!ct.IsCancellationRequested)
            {
                await ToExtension(new BxHelloAck(BrowserExtensionProtocol.Version, BrowserExtensionBroker.HostVersion, "unavailable", null));
                _ = Task.Run(() => ReconnectLoopAsync(ct), CancellationToken.None);
            }
        }
    }

    private async Task<bool> ToAgent(BxMessage m)
    {
        var pipe = _agent;
        if (pipe is null) return false;
        await _agentWrite.WaitAsync();
        try
        {
            await BrowserExtensionProtocol.WriteAsync(pipe, m, CancellationToken.None);
            return true;
        }
        catch (Exception)
        {
            return false;
        }
        finally
        {
            _agentWrite.Release();
        }
    }

    private async Task ToExtension(BxMessage m)
    {
        await _extensionWrite.WaitAsync();
        try
        {
            await BrowserExtensionProtocol.WriteAsync(_toExtension, m, CancellationToken.None);
        }
        catch (Exception)
        {
            // stdout gone: the browser closed the port.
        }
        finally
        {
            _extensionWrite.Release();
        }
    }

    private static string? IdOf(BxMessage m) => m switch
    {
        BxEvaluate e => e.Id,
        BxOutcome o => o.Id,
        BxFallbackReport r => r.Id,
        BxEmailCheck c => c.Id,
        _ => null,
    };

    private static string? TryGetId(byte[] frame)
    {
        try
        {
            using var doc = JsonDocument.Parse(frame);
            return doc.RootElement.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String && BrowserExtensionProtocol.IsUuid(id.GetString())
                ? id.GetString() : null;
        }
        catch (Exception)
        {
            return null;
        }
    }
}
