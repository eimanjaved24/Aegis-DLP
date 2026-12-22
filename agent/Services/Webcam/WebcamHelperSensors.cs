using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace EndpointDlp.Agent.Services;

// One running webcam worker, from the helper's point of view. Disposing it
// returns only once the process is gone, i.e. the camera is released.
public interface IWebcamWorker : IAsyncDisposable
{
    Task<string?> ReadLineAsync(); // null: the worker has ended
}

public sealed class ProcessWebcamWorker : IWebcamWorker
{
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(3);
    private readonly Process _process;

    private ProcessWebcamWorker(Process process) => _process = process;

    internal int ProcessId => _process.Id;

    public static IWebcamWorker Start(HelperWebcamPolicy policy) =>
        Start(policy, Environment.ProcessPath ?? throw new InvalidOperationException("The executable's path is unknown."));

    internal static ProcessWebcamWorker Start(HelperWebcamPolicy policy, string executable)
    {
        var process = Process.Start(new ProcessStartInfo
        {
            FileName = executable,
            ArgumentList = { WebcamWorkerHost.Argument },
            WorkingDirectory = Path.GetDirectoryName(executable),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = Encoding.UTF8,
        }) ?? throw new InvalidOperationException("The webcam worker did not start.");
        try
        {
            process.StandardInput.WriteLine(JsonSerializer.Serialize(policy, SessionHelperProtocol.JsonOptions));
            process.StandardInput.Flush();
        }
        catch (IOException)
        {
            // It ended already; ReadLineAsync reports that.
        }
        return new ProcessWebcamWorker(process);
    }

    public Task<string?> ReadLineAsync() => _process.StandardOutput.ReadLineAsync();

    public async ValueTask DisposeAsync()
    {
        try
        {
            _process.StandardInput.Close(); // asks it to stop
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException)
        {
        }
        if (!await ExitedAsync())
        {
            try
            {
                _process.Kill();
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
            }
            await ExitedAsync();
        }
        _process.Dispose();
    }

    private async Task<bool> ExitedAsync()
    {
        using var timeout = new CancellationTokenSource(StopTimeout);
        try
        {
            await _process.WaitForExitAsync(timeout.Token);
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }
}

// monitor_webcam inside the per-session helper: keeps one webcam worker
// running while the policy part is present and none otherwise, and forwards
// its reports to the service. A worker that fails is restarted with a growing
// delay, and the same problem is reported once, not on every attempt.
// Blackout mode: each confirmed detection also drives IWebcamBlackout, and
// the screen is uncovered once nothing has been seen for ClearAfter (or the
// camera stops). Any blackout failure leaves the screen visible and the
// detection is still reported.
public sealed class WebcamHelperSensors : IAsyncDisposable
{
    public static readonly TimeSpan MinBackoff = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan StallTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan HealthyRunTime = TimeSpan.FromMinutes(5);

    private readonly ISessionHelperChannel _channel;
    private readonly Func<HelperWebcamPolicy, IWebcamWorker> _start;
    private readonly TimeSpan _minBackoff;
    private readonly TimeSpan _stallTimeout;
    private readonly Func<HelperWebcamPolicy, IWebcamBlackout> _blackout;
    private readonly Func<DateTimeOffset> _now;
    private readonly TimeSpan _clearPoll;
    private readonly object _lock = new();
    private HelperWebcamPolicy? _policy;
    private CancellationTokenSource? _loop;
    private Task _task = Task.CompletedTask;

    public WebcamHelperSensors(ISessionHelperChannel channel, Func<HelperWebcamPolicy, IWebcamWorker>? start = null,
        TimeSpan? minBackoff = null, TimeSpan? stallTimeout = null,
        Func<HelperWebcamPolicy, IWebcamBlackout>? blackout = null, Func<DateTimeOffset>? now = null, TimeSpan? clearPoll = null)
    {
        _blackout = blackout ?? (p => new OverlayWebcamBlackout(p));
        _now = now ?? (() => DateTimeOffset.UtcNow);
        _clearPoll = clearPoll ?? TimeSpan.FromSeconds(1);
        _channel = channel;
        _start = start ?? ProcessWebcamWorker.Start;
        _minBackoff = minBackoff ?? MinBackoff;
        _stallTimeout = stallTimeout ?? StallTimeout;
    }

    // Called from the pipe loop with each policy (null = off).
    public void Apply(HelperWebcamPolicy? policy)
    {
        lock (_lock)
        {
            if (policy == _policy) return;
            _policy = policy;
            _loop?.Cancel();
            _loop = null;
            if (policy is null) return;
            var cts = _loop = new CancellationTokenSource();
            var previous = _task;
            // After the previous worker has gone: never two on one camera.
            _task = Task.Run(async () =>
            {
                await previous;
                await RunAsync(policy, cts.Token);
            });
        }
    }

    // How long without a sighting before the screen is uncovered. Blackout
    // analyses every frame, so a short gap is enough; otherwise longer than
    // two detection intervals, so one missed frame does not flicker it.
    internal static TimeSpan ClearAfter(HelperWebcamPolicy policy) => policy.Blackout
        ? WebcamBlackoutTuning.ClearAfter
        : TimeSpan.FromSeconds(Math.Max(3, 2 * policy.DetectionIntervalSeconds + 1));

    private async Task RunAsync(HelperWebcamPolicy policy, CancellationToken ct)
    {
        var failures = 0;
        var monitoring = false;
        string? problem = null;
        IWebcamBlackout? blackout = null;
        if (policy.Blackout)
        {
            try
            {
                blackout = _blackout(policy);
            }
            catch (Exception)
            {
                blackout = null; // fail open: detections are still reported
            }
        }
        var gate = new object();
        var covered = false;
        var lastSeen = DateTimeOffset.MinValue;
        var clearAfter = ClearAfter(policy);

        async Task Uncover()
        {
            if (blackout is null) return;
            lock (gate)
            {
                if (!covered) return;
                covered = false;
            }
            try
            {
                await blackout.ClearAsync(CancellationToken.None);
            }
            catch (Exception)
            {
                // the overlay closes itself at its own deadline
            }
        }

        using var clearLoop = new CancellationTokenSource();
        var clearTask = blackout is null ? Task.CompletedTask : Task.Run(async () =>
        {
            try
            {
                while (!clearLoop.IsCancellationRequested)
                {
                    await Task.Delay(_clearPoll, clearLoop.Token);
                    bool due;
                    lock (gate) due = covered && _now() - lastSeen >= clearAfter;
                    if (due) await Uncover();
                }
            }
            catch (OperationCanceledException)
            {
            }
        });

        async Task Forward(WebcamReport report)
        {
            if (blackout is not null)
            {
                if (report.Kind == WebcamReport.Detection)
                {
                    bool now;
                    try
                    {
                        now = await blackout.OnDetectionAsync(report, CancellationToken.None);
                    }
                    catch (Exception)
                    {
                        now = false;
                    }
                    lock (gate)
                    {
                        lastSeen = _now();
                        covered = now;
                    }
                    report = report with { Blackout = now };
                }
                else if (report.Kind is WebcamReport.Unavailable or WebcamReport.Error or WebcamReport.Stopped)
                {
                    await Uncover(); // the camera is not watching: never leave the screen black
                }
            }
            if (report.Kind is WebcamReport.Unavailable or WebcamReport.Error)
            {
                monitoring = false;
                if (problem == report.Reason) return;
                problem = report.Reason;
            }
            else if (report.Kind == WebcamReport.Started)
            {
                monitoring = true;
                problem = null;
            }
            await _channel.SendAsync(report, CancellationToken.None);
        }

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var ran = Stopwatch.StartNew();
                var ending = await RunWorkerAsync(policy, Forward, ct);
                if (ct.IsCancellationRequested) break;
                if (ending is not null) await Forward(new WebcamReport(WebcamReport.Error, Reason: ending, CameraId: policy.CameraId));
                failures = ran.Elapsed >= HealthyRunTime ? 1 : failures + 1;
                await Task.Delay(BackoffFor(failures), ct);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or SessionHelperProtocolException)
        {
            return; // the service is gone; the helper is about to exit
        }
        finally
        {
            clearLoop.Cancel();
            await clearTask;
            if (blackout is not null)
            {
                try
                {
                    await blackout.DisposeAsync(); // uncovers the screen
                }
                catch (Exception)
                {
                }
            }
        }

        if (!monitoring) return;
        try
        {
            await _channel.SendAsync(new WebcamReport(WebcamReport.Stopped, CameraId: policy.CameraId), CancellationToken.None);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or OperationCanceledException)
        {
        }
    }

    // Runs one worker to its end. Returns the error to report, or null when
    // the worker reported its own.
    private async Task<string?> RunWorkerAsync(HelperWebcamPolicy policy, Func<WebcamReport, Task> forward, CancellationToken ct)
    {
        IWebcamWorker worker;
        try
        {
            worker = _start(policy);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            return WebcamReasons.WorkerCrashed;
        }

        await using (worker)
        {
            var reportedError = false;
            while (true)
            {
                string? line;
                try
                {
                    // A pending read cannot be cancelled; it ends with the process.
                    line = await worker.ReadLineAsync().WaitAsync(_stallTimeout, ct);
                }
                catch (TimeoutException)
                {
                    return WebcamReasons.WorkerStalled;
                }
                catch (IOException)
                {
                    line = null;
                }
                if (line is null) return reportedError ? null : WebcamReasons.WorkerCrashed;
                if (line == WebcamWorkerHost.AliveLine || WebcamWorkerHost.Parse(line) is not { } report) continue;
                reportedError = report.Kind == WebcamReport.Error;
                await forward(report);
            }
        }
    }

    internal TimeSpan BackoffFor(int failures) =>
        TimeSpan.FromTicks(Math.Min(MaxBackoff.Ticks, _minBackoff.Ticks * (1L << Math.Clamp(failures - 1, 0, 10))));

    public async ValueTask DisposeAsync()
    {
        Apply(null);
        Task task;
        lock (_lock) task = _task;
        await Task.WhenAny(task, Task.Delay(TimeSpan.FromSeconds(8)));
    }
}
