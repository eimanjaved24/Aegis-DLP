namespace EndpointDlp.WebcamPrivacy.Enforcement.Tests;

// A clock the test moves by hand. Timers fire synchronously inside Advance.
public sealed class ManualTimeProvider(DateTimeOffset start) : TimeProvider
{
    private readonly object _lock = new();
    private readonly List<ManualTimer> _timers = [];
    private DateTimeOffset _now = start;

    public ManualTimeProvider() : this(new DateTimeOffset(2026, 11, 24, 12, 0, 0, TimeSpan.Zero)) { }

    public override DateTimeOffset GetUtcNow()
    {
        lock (_lock) return _now;
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        var timer = new ManualTimer(this, callback, state);
        timer.Change(dueTime, period);
        return timer;
    }

    public void Advance(TimeSpan by)
    {
        List<ManualTimer> due;
        lock (_lock)
        {
            _now += by;
            due = _timers.Where(t => t.DueAt is { } at && at <= _now).ToList();
            foreach (var t in due) t.DueAt = null; // one-shot is all the code under test uses
        }
        foreach (var t in due) t.Fire();
    }

    private sealed class ManualTimer(ManualTimeProvider owner, TimerCallback callback, object? state) : ITimer
    {
        public DateTimeOffset? DueAt { get; set; }

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            lock (owner._lock)
            {
                if (!owner._timers.Contains(this)) owner._timers.Add(this);
                DueAt = dueTime == Timeout.InfiniteTimeSpan ? null : owner._now + dueTime;
            }
            return true;
        }

        public void Fire() => callback(state);

        public void Dispose()
        {
            lock (owner._lock) owner._timers.Remove(this);
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

public sealed class FakeOverlay : IBlackoutOverlay
{
    private readonly object _lock = new();

    public int ShowCount { get; private set; }
    public int HideCount { get; private set; }
    public bool IsShown { get; private set; }
    public OverlayRequest? LastRequest { get; private set; }

    // Failure injection.
    public Exception? ThrowOnShow { get; set; }
    public int HideFailuresRemaining { get; set; }
    public bool HideLeavesShown { get; set; }
    // When set, ShowAsync waits for this before completing (or for cancellation).
    public TaskCompletionSource? ShowGate { get; set; }
    public TaskCompletionSource ShowStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public event EventHandler<OverlayUserActionEventArgs>? UserAction;

    public async Task ShowAsync(OverlayRequest request, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            ShowCount++;
            LastRequest = request;
        }
        ShowStarted.TrySetResult();
        if (ThrowOnShow is { } ex) throw ex;
        IsShown = true; // a slow show may have put windows up already
        if (ShowGate is { } gate) await gate.Task.WaitAsync(cancellationToken);
    }

    public Task HideAsync(CancellationToken cancellationToken)
    {
        lock (_lock) HideCount++;
        if (HideFailuresRemaining > 0)
        {
            HideFailuresRemaining--;
            throw new InvalidOperationException("simulated UI failure");
        }
        if (!HideLeavesShown) IsShown = false;
        return Task.CompletedTask;
    }

    public void Raise(OverlayUserActionKind kind) => UserAction?.Invoke(this, new OverlayUserActionEventArgs(kind));

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

public sealed class FakeDisplayProvider(params DisplayInfo[] displays) : IDisplayProvider
{
    public static readonly DisplayInfo Primary = new(@"\\.\DISPLAY1", 0, 0, 1920, 1080, true);
    public static readonly DisplayInfo Left = new(@"\\.\DISPLAY2", -1280, 0, 1280, 1024, false);
    public static readonly DisplayInfo Right = new(@"\\.\DISPLAY3", 1920, -200, 2560, 1440, false);

    public IReadOnlyList<DisplayInfo> Displays { get; set; } = displays.Length > 0 ? displays : [Primary];
    public bool Throw { get; set; }

    public IReadOnlyList<DisplayInfo> GetDisplays() =>
        Throw ? throw new InvalidOperationException("simulated enumeration failure") : Displays;
}

// Builds a controller wired to fakes, plus event helpers.
public sealed class Harness : IAsyncDisposable
{
    private int _seq;

    public Harness(PrivacyEnforcementOptions? options = null, FakeDisplayProvider? displays = null, TimeSpan? operationTimeout = null)
    {
        Time = new ManualTimeProvider();
        Overlay = new FakeOverlay();
        Displays = displays ?? new FakeDisplayProvider();
        Controller = new PrivacyEnforcementController(options ?? new PrivacyEnforcementOptions(), Overlay, Displays, Time,
            operationTimeout: operationTimeout);
        Controller.EnforcementRecorded += (_, r) => { lock (Records) Records.Add(r); };
    }

    public ManualTimeProvider Time { get; }
    public FakeOverlay Overlay { get; }
    public FakeDisplayProvider Displays { get; }
    public PrivacyEnforcementController Controller { get; }
    public List<PrivacyEnforcementRecord> Records { get; } = [];

    public PrivacyDetectionEvent Event(string type = "phone", double confidence = 0.94, bool confirmed = true,
        TimeSpan? age = null, int? consecutive = null) => new()
    {
        EventId = $"test-event-{Interlocked.Increment(ref _seq):000}",
        DetectionType = type,
        Confidence = confidence,
        DetectedAt = Time.GetUtcNow() - (age ?? TimeSpan.Zero),
        CameraId = "camera-0",
        Reason = $"confirmed_{type}_detection",
        Confirmed = confirmed,
        ConsecutiveDetections = consecutive,
    };

    public Task<PrivacyEnforcementDecision> Detect(string type = "phone", double confidence = 0.94, bool confirmed = true) =>
        Controller.HandleDetectionAsync(Event(type, confidence, confirmed));

    // For work the controller finishes on another thread (timer, user action).
    public static async Task WaitUntil(Func<bool> condition, int timeoutMs = 5000)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        while (!condition())
        {
            if (Environment.TickCount64 > deadline) throw new TimeoutException("condition not met in time");
            await Task.Delay(10);
        }
    }

    public ValueTask DisposeAsync() => Controller.DisposeAsync();
}
