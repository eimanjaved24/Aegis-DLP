using System.Collections.Concurrent;

namespace EndpointDlp.Agent.Services;

// Print detection. Runs while any print policy is on (monitor_printing,
// block_sensitive_printing or legacy block_printing) and is fully stopped
// otherwise -- no printer is opened and no job is read.
//
//   * One change-notification watch per printer (local and connections) on
//     its own thread, waiting with a timeout. A failed wait or re-arm (the
//     printer was removed, the spooler restarted) ends that thread; it is
//     never retried in a loop. The rescan timer re-attaches it.
//   * Every RescanInterval: re-enumerate printers (new printers, removed
//     printers, driver/port changes), re-attach broken watches, and poll each
//     printer's jobs once -- so a missed notification delays a job by at most
//     one interval, it never loses it.
//   * Each job is observed exactly once (PrintJobTracker): repeated
//     notifications for the same job are ignored, and it is enforced at most
//     once.
//   * Observation (and the pause, when enforcement may delete the job)
//     happens on the notification thread; inspection and the decision run on
//     a bounded queue drained by two dedicated worker threads (not the
//     thread pool, so a busy pool never delays a held job), and a slow job
//     never stalls detection on other printers.
//   * Stop / Dispose: watches closed, workers cancelled, and every job the
//     agent paused but did not decide on is resumed.
public interface IPrintMonitor
{
    PrintMonitorResult Apply(PrintPolicySnapshot snapshot);

    bool IsWatching { get; }
}

public sealed record PrintMonitorResult(bool Success, bool Changed, string Detail);

public sealed class PrintJobMonitor : IPrintMonitor, IDisposable
{
    public static readonly TimeSpan DefaultRescanInterval = TimeSpan.FromSeconds(30);
    private const int WaitTimeoutMs = 5000;
    private const int QueueCapacity = 500;
    private const int Workers = 2;

    private readonly IPrintSpooler _spooler;
    private readonly PrintJobProcessor _processor;
    private readonly PrintPolicyState _state;
    private readonly ILogger _logger;
    private readonly TimeSpan _rescanInterval;
    private readonly PrintJobTracker _tracker = new();
    private readonly ConcurrentDictionary<string, WatchedPrinter> _printers = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lifecycle = new();
    private bool _appRulesWarned;

    private CancellationTokenSource? _cts;
    private BlockingCollection<PendingPrintJob>? _queue;
    private Thread[] _workers = Array.Empty<Thread>();
    private Timer? _timer;
    private int _rescanning;

    public PrintJobMonitor(IPrintSpooler spooler, PrintJobProcessor processor, PrintPolicyState state, ILogger logger, TimeSpan? rescanInterval = null)
    {
        _spooler = spooler;
        _processor = processor;
        _state = state;
        _logger = logger;
        _rescanInterval = rescanInterval ?? DefaultRescanInterval;
    }

    public bool IsWatching
    {
        get
        {
            lock (_lifecycle) return _cts is not null;
        }
    }

    public int WatchedPrinterCount => _printers.Values.Count(p => p.Watch is not null && !p.Broken);

    public PrintMonitorResult Apply(PrintPolicySnapshot snapshot)
    {
        lock (_lifecycle)
        {
            _state.Apply(snapshot);
            var appRules = snapshot.WatchingActive && snapshot.Settings.HasUnenforceableAppRules;
            if (appRules && !_appRulesWarned)
                _logger.LogWarning("[PRINT] The print policy lists application rules; they are not enforced because Windows does not report which application submitted a job.");
            _appRulesWarned = appRules;
            if (snapshot.WatchingActive && _cts is null)
            {
                Start();
                return new PrintMonitorResult(true, true, $"Print monitoring started; watching {WatchedPrinterCount} of {_printers.Count} printer(s).");
            }
            if (!snapshot.WatchingActive && _cts is not null)
            {
                var count = _printers.Count;
                Stop();
                return new PrintMonitorResult(true, true, $"Print monitoring stopped; released {count} printer(s).");
            }
            return new PrintMonitorResult(true, false, snapshot.WatchingActive
                ? $"Print monitoring already running ({WatchedPrinterCount} of {_printers.Count} printer(s) watched); settings updated."
                : "Print monitoring already off.");
        }
    }

    private void Start()
    {
        _cts = new CancellationTokenSource();
        _queue = new BlockingCollection<PendingPrintJob>(QueueCapacity);
        var token = _cts.Token;
        var queue = _queue;
        _workers = Enumerable.Range(0, Workers)
            .Select(i => new Thread(() => Work(queue, token)) { IsBackground = true, Name = $"PrintDecision-{i}" })
            .ToArray();
        foreach (var worker in _workers) worker.Start();
        RescanAndPoll();
        _timer = new Timer(_ => RescanAndPoll(), null, _rescanInterval, _rescanInterval);
    }

    private void Stop()
    {
        _timer?.Dispose();
        _timer = null;
        _cts?.Cancel();
        SpinWait.SpinUntil(() => Volatile.Read(ref _rescanning) == 0, TimeSpan.FromSeconds(5)); // let an in-flight rescan finish
        foreach (var name in _printers.Keys.ToList()) Detach(name);
        _queue?.CompleteAdding();
        foreach (var worker in _workers) worker.Join(TimeSpan.FromSeconds(10));
        // Whatever never reached a decision is released, not left paused.
        while (_queue is not null && _queue.TryTake(out var pending)) _processor.ReleaseUnprocessed(pending);
        _queue?.Dispose();
        _cts?.Dispose();
        _cts = null;
        _queue = null;
        _workers = Array.Empty<Thread>();
        _tracker.Clear();
    }

    public void Dispose()
    {
        lock (_lifecycle)
        {
            if (_cts is not null) Stop();
        }
    }

    // Timer + start: printers, watches, then one poll of every printer.
    internal void RescanAndPoll()
    {
        if (Interlocked.Exchange(ref _rescanning, 1) == 1) return; // a slow rescan never piles up
        try
        {
            if (_cts is null || _cts.IsCancellationRequested) return;
            var enumeration = _spooler.EnumeratePrinters();
            if (enumeration.Error is not null)
            {
                // Spooler stopped/restarting: keep what we have, retry next tick.
                _logger.LogWarning("[PRINT] Printer enumeration failed ({Error}); retrying in {Seconds}s.", enumeration.Error, _rescanInterval.TotalSeconds);
                return;
            }

            var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var info in enumeration.Printers)
            {
                present.Add(info.Name);
                var watched = _printers.GetOrAdd(info.Name, _ => new WatchedPrinter(info));
                watched.Info = info; // driver/port changes take effect here
                if (watched.Watch is null || watched.Broken) Attach(watched);
            }
            foreach (var name in _printers.Keys.Where(n => !present.Contains(n)).ToList())
            {
                _logger.LogInformation("[PRINT] Printer '{Printer}' was removed; releasing its watch.", name);
                Detach(name);
            }

            foreach (var watched in _printers.Values) OnPrinterChanged(watched);
            _tracker.Prune(TimeSpan.FromHours(12), 20_000);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[PRINT] Rescan failed; retrying next interval.");
        }
        finally
        {
            Interlocked.Exchange(ref _rescanning, 0);
        }
    }

    private void Attach(WatchedPrinter watched)
    {
        watched.Watch?.Dispose();
        watched.Watch = _spooler.OpenWatch(watched.Info.Name, out var error);
        watched.Broken = watched.Watch is null;
        if (watched.Watch is null)
        {
            _logger.LogWarning("[PRINT] Could not watch '{Printer}' ({Error}); its jobs are still polled every {Seconds}s.", watched.Info.Name, error, _rescanInterval.TotalSeconds);
            return;
        }
        var watch = watched.Watch;
        var thread = new Thread(() => WatchLoop(watched, watch)) { IsBackground = true, Name = "PrintWatch" };
        watched.Thread = thread;
        thread.Start();
    }

    private void Detach(string name)
    {
        if (!_printers.TryRemove(name, out var watched)) return;
        watched.Stopping = true;
        watched.Watch?.Dispose(); // makes a pending Wait return
        if (watched.Thread is { } t && t != Thread.CurrentThread) t.Join(TimeSpan.FromSeconds(2));
    }

    private void WatchLoop(WatchedPrinter watched, IPrinterWatch watch)
    {
        while (!watched.Stopping)
        {
            var result = watch.Wait(WaitTimeoutMs);
            if (watched.Stopping) break;
            if (result == PrinterWaitResult.Timeout) continue;
            if (result == PrinterWaitResult.Failed)
            {
                watched.Broken = true;
                _logger.LogWarning("[PRINT] Watch on '{Printer}' failed (printer removed or spooler restarted); re-attaching on the next rescan.", watched.Info.Name);
                break;
            }
            OnPrinterChanged(watched);
            if (!watch.Rearm())
            {
                watched.Broken = true;
                _logger.LogWarning("[PRINT] Watch on '{Printer}' could not be re-armed; re-attaching on the next rescan.", watched.Info.Name);
                break;
            }
        }
    }

    private void OnPrinterChanged(WatchedPrinter watched)
    {
        var snapshot = _state.Current;
        var queue = _queue;
        if (!snapshot.WatchingActive || queue is null) return;

        var jobs = _spooler.EnumJobs(watched.Info.Name);
        if (jobs.Error is not null)
        {
            _logger.LogDebug("[PRINT] Listing jobs on '{Printer}' failed: {Error}.", watched.Info.Name, jobs.Error);
            return;
        }
        foreach (var job in jobs.Jobs)
        {
            if (job.IsDeleting) continue;
            var key = PrintJobProcessor.JobKeyOf(watched.Info.Name, job);
            if (!_tracker.TryObserve(key)) continue; // already seen: one observation, one decision per job
            PendingPrintJob? pending;
            try
            {
                pending = _processor.Observe(watched.Info, job, snapshot);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[PRINT] Observing job {Job} on '{Printer}' failed.", job.JobId, watched.Info.Name);
                continue;
            }
            if (pending is null) continue;
            bool queued;
            try
            {
                queued = queue.TryAdd(pending);
            }
            catch (InvalidOperationException)
            {
                queued = false; // stopping
            }
            if (!queued)
            {
                _logger.LogError("[PRINT] Print decision queue is full ({Capacity}); job {Job} on '{Printer}' is released unjudged.", QueueCapacity, job.JobId, watched.Info.Name);
                _processor.ReleaseUnprocessed(pending);
            }
        }
    }

    private void Work(BlockingCollection<PendingPrintJob> queue, CancellationToken ct)
    {
        try
        {
            foreach (var pending in queue.GetConsumingEnumerable(ct))
            {
                try
                {
                    _processor.Process(pending, ct);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    _processor.ReleaseUnprocessed(pending);
                    return;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "[PRINT] Processing job {Job} on '{Printer}' failed.", pending.Job.JobId, pending.Printer.Name);
                    _processor.ReleaseUnprocessed(pending);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // stopping
        }
    }

    private sealed class WatchedPrinter
    {
        public WatchedPrinter(PrinterInfo info) => Info = info;
        public volatile PrinterInfo Info;
        public IPrinterWatch? Watch;
        public Thread? Thread;
        public volatile bool Broken;
        public volatile bool Stopping;
    }
}

// Which jobs have been observed (printer|job id|submitted time). Job ids are
// reused after a spooler restart; the submission time tells them apart.
public sealed class PrintJobTracker
{
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);

    public bool TryObserve(string jobKey) => _seen.TryAdd(jobKey, DateTimeOffset.UtcNow);

    public int Count => _seen.Count;

    public void Clear() => _seen.Clear();

    public void Prune(TimeSpan maxAge, int maxEntries)
    {
        var cutoff = DateTimeOffset.UtcNow - maxAge;
        foreach (var (key, at) in _seen)
            if (at < cutoff) _seen.TryRemove(key, out _);
        if (_seen.Count > maxEntries)
            foreach (var (key, _) in _seen.OrderBy(e => e.Value).Take(_seen.Count - maxEntries).ToList())
                _seen.TryRemove(key, out _);
    }
}
