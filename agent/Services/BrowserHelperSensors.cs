using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading.Channels;
using Microsoft.Extensions.Logging.Abstractions;

namespace EndpointDlp.Agent.Services;

// Where the browser is sensed. The installed service runs in Session 0,
// which has no view of any user's windows: GetForegroundWindow returns
// nothing there and UI Automation sees no browser. So the address bar
// (detect_phishing_url) and file dialogs (monitor_browser_uploads) are read
// by the per-session helper (BrowserHelperSensors) and reported over its
// pipe. Only an agent started by hand inside a user session (`dotnet run`)
// can see a desktop itself; it then senses in-process and asks for no helper.
public static class AgentDesktop
{
    private static readonly Lazy<bool> Own = new(() =>
    {
        using var self = Process.GetCurrentProcess();
        return self.SessionId != 0;
    });

    public static bool Available => Own.Value;
}

// What the helper should sense in browsers, from the effective policies.
public sealed class BrowserSensingPolicyState
{
    private readonly PhishingDetectionState _phishing;
    private readonly bool _agentHasDesktop;

    public BrowserSensingPolicyState(PhishingDetectionState phishing, bool agentHasDesktop)
    {
        _phishing = phishing;
        _agentHasDesktop = agentHasDesktop;
    }

    // A monitor_browser_uploads policy applies; set by PolicyWorker.
    public volatile bool UploadsActive;

    // Null: nothing to sense.
    public HelperBrowserPolicy? ToHelperPolicy(int addressIntervalSeconds)
    {
        var addresses = _phishing.Enabled;
        var dialogs = UploadsActive;
        return _agentHasDesktop || (!addresses && !dialogs)
            ? null
            : new HelperBrowserPolicy(addresses, Math.Clamp(addressIntervalSeconds, 5, 300), dialogs);
    }
}

// Browser sensors inside the per-session helper.
//   * Addresses: every AddressIntervalSeconds, the address bar of the browser
//     in the foreground, if the foreground window is a browser's. Sent when it
//     changes and at least every KeepAlive.
//   * File dialogs: FileDialogWatcher, plus the page's host (never the full
//     address) read when the dialog closes.
// Nothing is judged, stored or logged here; the service decides what is in
// scope and analyzes it.
public sealed class BrowserHelperSensors : IAsyncDisposable
{
    public static readonly TimeSpan KeepAlive = TimeSpan.FromSeconds(60);
    private const int OutboxCapacity = 1024;
    private static readonly TimeSpan PageReuse = TimeSpan.FromSeconds(2);

    public sealed record ForegroundAddress(string Browser, int ProcessId, string Address);

    private sealed record Selection(string Browser, int ProcessId, string? Host, string Path);

    private readonly ISessionHelperChannel _channel;
    private readonly Func<ForegroundAddress?> _readForeground;
    private readonly Func<BrowserFileDialogDetection, (int ProcessId, string? Host)> _describePage;
    private readonly Func<Action<BrowserFileDialogDetection>, IDisposable> _startDialogWatcher;
    private readonly Func<DateTime> _utcNow;

    private readonly object _lock = new();
    private HelperBrowserPolicy? _policy;
    private CancellationTokenSource? _addressLoop;
    private CancellationTokenSource? _dialogLoop;
    private IDisposable? _watcher;
    private ForegroundAddress? _last;
    private DateTime _lastSent;

    public BrowserHelperSensors(
        ISessionHelperChannel channel,
        Func<ForegroundAddress?> readForeground,
        Func<BrowserFileDialogDetection, (int ProcessId, string? Host)> describePage,
        Func<Action<BrowserFileDialogDetection>, IDisposable> startDialogWatcher,
        Func<DateTime>? utcNow = null)
    {
        _channel = channel;
        _readForeground = readForeground;
        _describePage = describePage;
        _startDialogWatcher = startDialogWatcher;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
    }

    [SupportedOSPlatform("windows")]
    public BrowserHelperSensors(ISessionHelperChannel channel)
        : this(channel, ReadForeground, new PageReader().Describe, StartWatcher)
    {
    }

    // Called from the pipe loop with each policy (null = off). Returns
    // whether file dialogs are watched (null when not asked to), and why not.
    public (bool? Dialogs, string? Reason) Apply(HelperBrowserPolicy? policy)
    {
        lock (_lock)
        {
            var old = _policy;
            _policy = policy;

            int? oldInterval = old is { ReadAddress: true } ? old.AddressIntervalSeconds : null;
            int? interval = policy is { ReadAddress: true } ? policy.AddressIntervalSeconds : null;
            if (interval != oldInterval)
            {
                _addressLoop?.Cancel();
                _addressLoop = null;
                if (interval is { } seconds)
                {
                    _addressLoop = new CancellationTokenSource();
                    var ct = _addressLoop.Token;
                    _ = Task.Run(() => AddressLoopAsync(TimeSpan.FromSeconds(seconds), ct), CancellationToken.None);
                }
            }

            if (policy is not { WatchFileDialogs: true })
            {
                StopDialogs();
                return (null, null);
            }
            if (_watcher is null)
            {
                try
                {
                    StartDialogs();
                }
                catch (Exception)
                {
                    StopDialogs();
                    return (false, "File dialogs cannot be watched (UI Automation unavailable).");
                }
            }
            return (true, null);
        }
    }

    private void StartDialogs()
    {
        var outbox = Channel.CreateBounded<Selection>(new BoundedChannelOptions(OutboxCapacity) { SingleReader = true });
        _dialogLoop = new CancellationTokenSource();
        var ct = _dialogLoop.Token;
        _watcher = _startDialogWatcher(d =>
        {
            if (Describe(d) is { } selection)
            {
                outbox.Writer.TryWrite(selection);
            }
        });
        _ = Task.Run(() => SendSelectionsAsync(outbox.Reader, ct), CancellationToken.None);
    }

    private void StopDialogs()
    {
        _dialogLoop?.Cancel();
        _dialogLoop = null;
        try
        {
            _watcher?.Dispose();
        }
        catch (Exception)
        {
            // UI Automation is already gone.
        }
        _watcher = null;
    }

    private async Task AddressLoopAsync(TimeSpan interval, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (SampleAddress() is { } message)
                {
                    await _channel.SendAsync(message, ct);
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
            {
                return;
            }
            catch (Exception)
            {
                // One failed read or out-of-range value: try again next time.
            }
            try
            {
                await Task.Delay(interval, ct);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    // One sample; null when no browser is in front, or nothing changed and
    // the keep-alive is not due.
    internal BrowserAddressObserved? SampleAddress()
    {
        if (_readForeground() is not { } seen)
        {
            return null;
        }
        var now = _utcNow();
        if (seen == _last && now - _lastSent < KeepAlive)
        {
            return null;
        }
        _last = seen;
        _lastSent = now;
        var address = seen.Address.Length > SessionHelperProtocol.MaxAddressChars
            ? seen.Address[..SessionHelperProtocol.MaxAddressChars]
            : seen.Address;
        return new BrowserAddressObserved(seen.Browser, seen.ProcessId, address);
    }

    private Selection? Describe(BrowserFileDialogDetection d)
    {
        if (string.IsNullOrEmpty(d.SelectedFilePath) || d.SelectedFilePath.Length > SessionHelperProtocol.MaxPathChars)
        {
            return null;
        }
        var pid = d.BrowserProcessId;
        string? host = null;
        try
        {
            (pid, host) = _describePage(d);
        }
        catch (Exception)
        {
            // The selection counts even when the page can't be read.
        }
        return new Selection(d.BrowserProcessName, pid, host, d.SelectedFilePath);
    }

    // A multi-file selection arrives one path at a time: whatever is waiting
    // goes out together, so it can't run into the pipe's rate limit.
    private async Task SendSelectionsAsync(ChannelReader<Selection> reader, CancellationToken ct)
    {
        try
        {
            while (await reader.WaitToReadAsync(ct))
            {
                await Task.Delay(TimeSpan.FromMilliseconds(250), ct);
                while (reader.TryRead(out var first))
                {
                    var paths = new List<string> { first.Path };
                    while (paths.Count < SessionHelperProtocol.MaxFiles && reader.TryPeek(out var next)
                        && next with { Path = first.Path } == first)
                    {
                        reader.TryRead(out _);
                        paths.Add(next.Path);
                    }
                    try
                    {
                        await _channel.SendAsync(new BrowserFilesSelected(first.Browser, first.ProcessId, first.Host, paths), ct);
                    }
                    catch (SessionHelperProtocolException)
                    {
                        // Out-of-range values are dropped, never sent.
                    }
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
        {
            // Turned off, or the service went away.
        }
    }

    public ValueTask DisposeAsync()
    {
        Apply(null);
        return ValueTask.CompletedTask;
    }

    [SupportedOSPlatform("windows")]
    internal static ForegroundAddress? ReadForeground()
    {
        var pid = (int)PasteKeyHook.ForegroundProcessId();
        if (pid == 0 || !BrowserProcessMonitor.IsBrowserProcess(pid, out var browser))
        {
            return null;
        }
        var text = BrowserAddressBarReader.TryGetAddressBarText(pid, browser, dialogOwnerWindowHandle: 0);
        return text is null ? null : new ForegroundAddress(browser, pid, text);
    }

    [SupportedOSPlatform("windows")]
    private static IDisposable StartWatcher(Action<BrowserFileDialogDetection> onDetection)
    {
        // Every selection is reported; the service applies the policy's scope.
        var watcher = new FileDialogWatcher(NullLogger<FileDialogWatcher>.Instance, onDetection, _ => true);
        watcher.Start();
        return watcher;
    }

    // The page behind a closed dialog: its host, and the process that owns the
    // browser window (the dialog can belong to a short-lived process of its own).
    [SupportedOSPlatform("windows")]
    private sealed class PageReader
    {
        private (long Window, int ProcessId, string? Host, DateTime At)? _recent;

        public (int ProcessId, string? Host) Describe(BrowserFileDialogDetection d)
        {
            // One dialog, many files: read the page once.
            if (_recent is { } r && r.Window != 0 && r.Window == d.DialogOwnerWindowHandle && DateTime.UtcNow - r.At < PageReuse)
            {
                return (r.ProcessId, r.Host);
            }
            var pid = d.BrowserProcessId;
            if (d.DialogOwnerWindowHandle != 0)
            {
                GetWindowThreadProcessId(new IntPtr(d.DialogOwnerWindowHandle), out var owner);
                if (owner != 0 && BrowserProcessMonitor.IsBrowserProcess((int)owner, out _))
                {
                    pid = (int)owner;
                }
            }
            var text = BrowserAddressBarReader.TryGetAddressBarText(pid, d.BrowserProcessName, d.DialogOwnerWindowHandle);
            var host = BrowserUploadDestination.NormalizeHost(text);
            _recent = (d.DialogOwnerWindowHandle, pid, host, DateTime.UtcNow);
            return (pid, host);
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
}
