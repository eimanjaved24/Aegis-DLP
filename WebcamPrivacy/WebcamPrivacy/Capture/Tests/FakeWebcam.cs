namespace EndpointDlp.WebcamPrivacy.Capture.Tests;

/// <summary>Scriptable stand-in for real camera hardware.</summary>
internal sealed class FakeWebcamProvider : IWebcamProvider
{
    public const int FrameWidth = 4;
    public const int FrameHeight = 3;

    private int _openCalls;
    private int _enumerateCalls;
    private int _openDevices;

    public List<WebcamDeviceInfo> Cameras { get; } = new() { new WebcamDeviceInfo(0, "Fake camera 0") };

    /// <summary>When false, Open returns null (camera missing or busy).</summary>
    public volatile bool Available = true;

    /// <summary>When true, Open throws (broken driver).</summary>
    public volatile bool ThrowOnOpen;

    public int OpenCalls => Volatile.Read(ref _openCalls);
    public int EnumerateCalls => Volatile.Read(ref _enumerateCalls);

    /// <summary>Devices currently open (opened and not yet disposed). 0 means the camera is released.</summary>
    public int OpenDevices => Volatile.Read(ref _openDevices);

    public List<FakeWebcamDevice> Devices { get; } = new();

    public FakeWebcamDevice LastDevice
    {
        get { lock (Devices) return Devices[^1]; }
    }

    public IReadOnlyList<WebcamDeviceInfo> GetAvailableCameras()
    {
        Interlocked.Increment(ref _enumerateCalls);
        return Cameras.ToArray();
    }

    public IWebcamDevice? Open(int cameraId, int requestedWidth, int requestedHeight)
    {
        Interlocked.Increment(ref _openCalls);
        if (ThrowOnOpen) throw new InvalidOperationException("driver exploded");
        if (!Available) return null;

        var device = new FakeWebcamDevice(cameraId, this);
        lock (Devices) Devices.Add(device);
        Interlocked.Increment(ref _openDevices);
        return device;
    }

    internal void DeviceDisposed() => Interlocked.Decrement(ref _openDevices);
}

internal sealed class FakeWebcamDevice : IWebcamDevice
{
    private readonly FakeWebcamProvider _owner;
    private int _reads;
    private int _disposed;

    public FakeWebcamDevice(int cameraId, FakeWebcamProvider owner)
    {
        CameraId = cameraId;
        _owner = owner;
    }

    public int CameraId { get; }

    /// <summary>Set false to simulate unplugging the camera.</summary>
    public volatile bool Connected = true;

    /// <summary>Number of upcoming reads that fail (transient glitch).</summary>
    public volatile int FailNextReads;

    /// <summary>When true, TryRead throws.</summary>
    public volatile bool ThrowOnRead;

    public bool Disposed => Volatile.Read(ref _disposed) != 0;
    public int Reads => Volatile.Read(ref _reads);
    public bool IsOpen => Connected && !Disposed;

    public bool TryRead(out WebcamRawFrame frame)
    {
        frame = default;
        if (!IsOpen) return false;
        if (ThrowOnRead) throw new InvalidOperationException("read exploded");

        if (FailNextReads > 0)
        {
            FailNextReads--;
            return false;
        }

        var n = Interlocked.Increment(ref _reads);
        var data = new byte[FakeWebcamProvider.FrameWidth * FakeWebcamProvider.FrameHeight * 3];
        Array.Fill(data, (byte)(n % 250));
        frame = new WebcamRawFrame(data, FakeWebcamProvider.FrameWidth, FakeWebcamProvider.FrameHeight);
        return true;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _owner.DeviceDisposed();
    }
}

internal static class TestHelpers
{
    /// <summary>Records every requested wait and returns quickly, so pacing logic runs instantly.</summary>
    public sealed class FakeClock
    {
        private readonly object _lock = new();
        private readonly List<TimeSpan> _sleeps = new();

        public IReadOnlyList<TimeSpan> Sleeps
        {
            get { lock (_lock) return _sleeps.ToArray(); }
        }

        public bool Sleep(TimeSpan delay, CancellationToken token)
        {
            lock (_lock) _sleeps.Add(delay);
            Thread.Sleep(1); // do not spin a core
            return !token.IsCancellationRequested;
        }
    }

    public static WebcamCaptureService NewService(
        FakeWebcamProvider provider,
        WebcamCaptureOptions options,
        out FakeClock clock)
    {
        var fake = new FakeClock();
        clock = fake;
        return new WebcamCaptureService(options, provider, logger: null, fake.Sleep, stopTimeout: TimeSpan.FromSeconds(5));
    }

    public static WebcamCaptureOptions Enabled(Func<WebcamCaptureOptions, WebcamCaptureOptions>? tweak = null)
    {
        var o = new WebcamCaptureOptions { Enabled = true };
        return tweak is null ? o : tweak(o);
    }

    public static async Task<bool> WaitUntil(Func<bool> condition, int timeoutMs = 5000)
    {
        var timer = System.Diagnostics.Stopwatch.StartNew();
        while (!condition())
        {
            if (timer.ElapsedMilliseconds > timeoutMs) return false;
            await Task.Delay(5);
        }

        return true;
    }

    public static List<WebcamCaptureState> RecordStates(WebcamCaptureService service)
    {
        var states = new List<WebcamCaptureState>();
        service.StatusChanged += (_, s) => { lock (states) states.Add(s.State); };
        return states;
    }

    public static bool Has(List<WebcamCaptureState> states, WebcamCaptureState state)
    {
        lock (states) return states.Contains(state);
    }
}
