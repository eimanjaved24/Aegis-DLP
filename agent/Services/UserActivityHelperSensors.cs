using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// monitor_user_activity sensors inside the per-session helper. Every
// SampleIntervalSeconds: how long since the session's last input
// (GetLastInputInfo -- a timestamp only; no hook, no keys, no pointer
// positions) and which process owns the foreground window (its id and
// executable name -- never the window title). Sends UserActivitySample when
// the idle state or foreground process changes, and at least every
// UserActivitySample.KeepAliveSeconds.
public sealed class UserActivityHelperSensors : IAsyncDisposable
{
    private readonly ISessionHelperChannel _channel;
    private readonly Func<uint?> _idleMilliseconds;
    private readonly Func<uint> _foregroundProcessId;
    private readonly Func<uint, string> _processName;
    private readonly Func<DateTime> _utcNow;
    private readonly object _lock = new();
    private CancellationTokenSource? _loop;
    private Task? _task;
    private HelperUserActivityPolicy? _policy;
    private UserActivitySample? _last;
    private DateTime _lastSent;

    public UserActivityHelperSensors(ISessionHelperChannel channel, Func<uint?> idleMilliseconds, Func<uint> foregroundProcessId,
        Func<uint, string> processName, Func<DateTime>? utcNow = null)
    {
        _channel = channel;
        _idleMilliseconds = idleMilliseconds;
        _foregroundProcessId = foregroundProcessId;
        _processName = processName;
        _utcNow = utcNow ?? (() => DateTime.UtcNow);
    }

    [SupportedOSPlatform("windows")]
    public UserActivityHelperSensors(ISessionHelperChannel channel)
        : this(channel, IdleMillisecondsNow, PasteKeyHook.ForegroundProcessId, ClipboardHelperSensors.ProcessName)
    {
    }

    public bool Running => _task is { IsCompleted: false };

    // Called from the pipe loop with each policy (null = off).
    public void Apply(HelperUserActivityPolicy? policy)
    {
        lock (_lock)
        {
            if (Equals(policy, _policy)) return;
            _policy = policy;
            _last = null; // send a fresh report under the new settings
            _loop?.Cancel();
            _loop = null;
            _task = null;
            if (policy is null) return;
            var cts = new CancellationTokenSource();
            _loop = cts;
            _task = Task.Run(() => RunAsync(policy, cts.Token));
        }
    }

    private async Task RunAsync(HelperUserActivityPolicy policy, CancellationToken ct)
    {
        var interval = TimeSpan.FromSeconds(policy.SampleIntervalSeconds);
        while (!ct.IsCancellationRequested)
        {
            var message = Sample(policy);
            if (message is not null)
            {
                try
                {
                    await _channel.SendAsync(message, ct);
                }
                catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
                {
                    return;
                }
                catch (SessionHelperProtocolException)
                {
                    // Out-of-range values are dropped, never sent.
                }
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

    // One sample; the report to send, or null when nothing changed and the
    // keep-alive is not due.
    internal UserActivitySample? Sample(HelperUserActivityPolicy policy)
    {
        var idleMs = _idleMilliseconds();
        var idleSeconds = idleMs is { } ms ? (int)Math.Min(ms / 1000, 31u * 86400) : 0;
        var idle = policy.TrackIdle && idleMs is not null && idleSeconds >= policy.IdleThresholdSeconds;
        uint pid = 0;
        string? name = null;
        if (policy.TrackForeground)
        {
            pid = _foregroundProcessId();
            if (pid != 0)
            {
                name = _processName(pid);
                if (name.Length > SessionHelperProtocol.MaxProcessNameChars) name = name[..SessionHelperProtocol.MaxProcessNameChars];
            }
        }
        var sample = new UserActivitySample(idle, idleSeconds, pid, name);
        var now = _utcNow();
        var changed = _last is null || _last.Idle != sample.Idle || _last.ForegroundProcessId != sample.ForegroundProcessId;
        if (!changed && now - _lastSent < TimeSpan.FromSeconds(UserActivitySample.KeepAliveSeconds)) return null;
        _last = sample;
        _lastSent = now;
        return sample;
    }

    public async ValueTask DisposeAsync()
    {
        Task? task;
        lock (_lock)
        {
            _loop?.Cancel();
            task = _task;
            _loop = null;
            _task = null;
            _policy = null;
        }
        if (task is not null)
        {
            try
            {
                await task.WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch (Exception)
            {
                // shutting down
            }
        }
    }

    // Milliseconds since the session's last keyboard or mouse input; null
    // when Windows does not say.
    [SupportedOSPlatform("windows")]
    private static uint? IdleMillisecondsNow()
    {
        var info = new LASTINPUTINFO { cbSize = (uint)Marshal.SizeOf<LASTINPUTINFO>() };
        if (!GetLastInputInfo(ref info)) return null;
        return unchecked((uint)Environment.TickCount - info.dwTime);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LASTINPUTINFO
    {
        public uint cbSize;
        public uint dwTime;
    }

    [DllImport("user32.dll")]
    private static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);
}
