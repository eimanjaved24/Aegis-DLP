using System.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace EndpointDlp.WebcamPrivacy.Capture;

/// <summary>
/// Webcam capture engine: opens one camera, reads frames at 2-5 FPS on its own
/// background thread, and hands them to consumers through an event and a small
/// bounded buffer. It only acquires frames. It knows nothing about detection or
/// enforcement, and a detector never needs to know how the camera was opened.
///
/// Threading: all camera calls (open, read, release) happen on ONE dedicated
/// thread, because camera drivers (DirectShow/COM) do not like being touched
/// from changing thread-pool threads. Public methods are safe to call from any thread.
///
/// Privacy: frames live in memory only. This class never writes images
/// anywhere, never sends them anywhere and never logs them (logs contain state
/// changes and counters only).
///
/// Usage:
/// <code>
/// await using var capture = new WebcamCaptureService(options);
/// await capture.StartAsync();
/// var frame = await capture.WaitForFrameAsync(token); // newest frame, BGR24
/// await capture.StopAsync();                          // releases the camera
/// </code>
/// </summary>
public sealed class WebcamCaptureService : IAsyncDisposable, IDisposable
{
    /// <summary>Consecutive failed reads before the camera is treated as lost.</summary>
    internal const int MaxConsecutiveReadFailures = 5;

    private static readonly TimeSpan DefaultStopTimeout = TimeSpan.FromSeconds(5);

    private readonly WebcamCaptureOptions _options;
    private readonly IWebcamProvider _provider;
    private readonly ILogger _logger;
    private readonly Func<TimeSpan, CancellationToken, bool> _sleep;
    private readonly TimeSpan _stopTimeout;
    private readonly WebcamFrameBuffer _buffer;

    private readonly SemaphoreSlim _lifecycle = new(1, 1);
    private readonly object _statusLock = new();
    private readonly object _probeLock = new();

    private Session? _session;
    private int _disposed;
    private IReadOnlyList<WebcamDeviceInfo> _cachedCameras = Array.Empty<WebcamDeviceInfo>();

    // Status fields, guarded by _statusLock.
    private WebcamCaptureState _state;
    private int? _cameraId;
    private int? _frameWidth;
    private int? _frameHeight;
    private string? _lastError;
    private DateTimeOffset _stateChangedAt = DateTimeOffset.UtcNow;
    private DateTimeOffset? _lastFrameAt;
    private long _framesCaptured;
    private int _reconnectAttempts;

    /// <param name="options">Settings. Out-of-range values are clamped (see <see cref="WebcamCaptureOptions.Normalize"/>). Null = defaults (disabled).</param>
    /// <param name="provider">Camera access. Null = real OpenCV camera. Pass a fake in tests.</param>
    /// <param name="logger">Optional. Only state changes and counters are logged, never image data.</param>
    public WebcamCaptureService(
        WebcamCaptureOptions? options = null,
        IWebcamProvider? provider = null,
        ILogger? logger = null)
        : this(options, provider, logger, sleep: null, stopTimeout: null)
    {
    }

    /// <summary>
    /// Test seam. <paramref name="sleep"/> waits for the given time and returns
    /// false if cancellation was requested; tests pass a fake so pacing and
    /// reconnect logic run instantly and the requested delays can be inspected.
    /// </summary>
    internal WebcamCaptureService(
        WebcamCaptureOptions? options,
        IWebcamProvider? provider,
        ILogger? logger,
        Func<TimeSpan, CancellationToken, bool>? sleep,
        TimeSpan? stopTimeout)
    {
        var requested = options ?? new WebcamCaptureOptions();
        _options = requested.Normalize();
        _provider = provider ?? new OpenCvWebcamProvider();
        _logger = logger ?? NullLogger.Instance;
        _sleep = sleep ?? DefaultSleep;
        _stopTimeout = stopTimeout ?? DefaultStopTimeout;
        _buffer = new WebcamFrameBuffer(_options.BufferSize);
        _state = _options.Enabled ? WebcamCaptureState.Stopped : WebcamCaptureState.Disabled;

        foreach (var problem in requested.Validate())
        {
            _logger.LogWarning("Webcam option adjusted: {Problem}", problem);
        }
    }

    /// <summary>
    /// Raised on the capture thread for every frame. Keep handlers short: a slow
    /// handler delays the next capture. For heavy work (detection) use
    /// <see cref="WaitForFrameAsync"/> or <see cref="TryTakeLatestFrame"/> instead.
    /// An exception thrown by a handler is caught and does not stop capture.
    /// </summary>
    public event EventHandler<WebcamFrameEventArgs>? FrameCaptured;

    /// <summary>Raised whenever the state or error message changes.</summary>
    public event EventHandler<WebcamCaptureStatus>? StatusChanged;

    /// <summary>The settings in effect (after clamping).</summary>
    public WebcamCaptureOptions Options => _options;

    /// <summary>
    /// Lists cameras. Does not touch hardware while capture is active: it returns
    /// the last known list instead (the active camera is always included), so
    /// discovery can never fight with a running capture. Call it before
    /// <see cref="StartAsync"/> for a fresh scan.
    /// </summary>
    public IReadOnlyList<WebcamDeviceInfo> GetAvailableCameras()
    {
        ThrowIfDisposed();

        lock (_probeLock)
        {
            if (Volatile.Read(ref _session) is not null)
            {
                return CachedWithActiveCamera();
            }

            try
            {
                _cachedCameras = _provider.GetAvailableCameras();
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Webcam discovery failed: {Error}", ex.GetType().Name);
                _cachedCameras = Array.Empty<WebcamDeviceInfo>();
            }

            return _cachedCameras;
        }
    }

    /// <summary>Current state and counters.</summary>
    public WebcamCaptureStatus GetStatus()
    {
        lock (_statusLock)
        {
            return BuildStatusLocked();
        }
    }

    /// <summary>
    /// Starts capturing on a background thread and returns once the first camera
    /// open attempt has finished. Check the returned status: Running means
    /// frames are flowing, Reconnecting means the camera was not available yet
    /// and the engine keeps retrying, Faulted means it gave up, Disabled means
    /// the policy is off and the camera was never touched.
    /// Calling it while already running returns the current status.
    /// </summary>
    public async Task<WebcamCaptureStatus> StartAsync(CancellationToken cancellationToken = default)
    {
        ThrowIfDisposed();
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);

        Session session;
        try
        {
            ThrowIfDisposed();

            if (_session is { } existing)
            {
                if (!existing.Done.Task.IsCompleted)
                {
                    return GetStatus();
                }

                // The previous run ended by itself (faulted): clean up and start fresh.
                existing.Cts.Dispose();
                Volatile.Write(ref _session, null);
            }

            if (!_options.Enabled)
            {
                SetState(WebcamCaptureState.Disabled);
                return GetStatus();
            }

            _buffer.Clear();
            lock (_statusLock)
            {
                _framesCaptured = 0;
                _reconnectAttempts = 0;
                _frameWidth = null;
                _frameHeight = null;
                _lastFrameAt = null;
            }

            session = new Session();
            Volatile.Write(ref _session, session);
            SetState(WebcamCaptureState.Starting);

            var thread = new Thread(() => CaptureLoop(session))
            {
                IsBackground = true,
                Name = "AegisWebcamCapture",
            };
            thread.Start();
        }
        finally
        {
            _lifecycle.Release();
        }

        try
        {
            await session.Started.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // The caller gave up waiting: do not leave a camera running that nobody asked for.
            await StopAsync(CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        return GetStatus();
    }

    /// <summary>
    /// Stops capture and waits until the camera has been released. Safe to call
    /// when not running, and safe to call more than once.
    /// </summary>
    public async Task StopAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0) return;
        await StopCoreAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Takes the newest buffered frame (older ones are discarded and counted as
    /// dropped). Returns false when nothing is waiting.
    /// </summary>
    public bool TryTakeLatestFrame(out WebcamFrame? frame) => _buffer.TryTakeLatest(out frame);

    /// <summary>
    /// Waits for the next frame and returns the newest one. Returns null if the
    /// service is disposed while waiting. Throws <see cref="OperationCanceledException"/>
    /// when <paramref name="cancellationToken"/> is cancelled.
    /// </summary>
    public Task<WebcamFrame?> WaitForFrameAsync(CancellationToken cancellationToken = default) =>
        _buffer.WaitForFrameAsync(cancellationToken);

    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;

        try
        {
            await StopCoreAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Webcam stop during dispose failed: {Error}", ex.GetType().Name);
        }

        _buffer.Close();
        _lifecycle.Dispose();
    }

    // ------------------------------------------------------------------ stop

    private async Task StopCoreAsync(CancellationToken cancellationToken)
    {
        await _lifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var session = _session;
            if (session is null) return;

            if (!session.Done.Task.IsCompleted)
            {
                SetState(WebcamCaptureState.Stopping);
                session.Cts.Cancel();

                try
                {
                    await session.Done.Task.WaitAsync(_stopTimeout, cancellationToken).ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    // The capture thread is stuck inside a driver call. It will release
                    // the camera as soon as that call returns; surface the problem.
                    SetState(WebcamCaptureState.Faulted, "capture thread did not stop in time");
                    return;
                }
            }

            Volatile.Write(ref _session, null);
            session.Cts.Dispose();
            _buffer.Clear();
            SetState(WebcamCaptureState.Stopped);
        }
        finally
        {
            _lifecycle.Release();
        }
    }

    // ----------------------------------------------------------- capture loop

    private void CaptureLoop(Session session)
    {
        var token = session.Cts.Token;
        IWebcamDevice? device = null;
        var firstAttempt = true;
        var readFailures = 0;
        var timer = new Stopwatch();

        try
        {
            while (!token.IsCancellationRequested)
            {
                if (device is null)
                {
                    if (!firstAttempt)
                    {
                        lock (_statusLock) _reconnectAttempts++;
                    }

                    device = OpenDevice(out var openError);

                    if (device is null)
                    {
                        firstAttempt = false;

                        if (!_options.ReconnectEnabled)
                        {
                            SetState(WebcamCaptureState.Faulted, openError);
                            return;
                        }

                        SetState(WebcamCaptureState.Reconnecting, openError);
                        session.Started.TrySetResult();
                        if (!_sleep(_options.ReconnectInterval, token)) break;
                        continue;
                    }

                    firstAttempt = false;
                    readFailures = 0;
                    SetState(WebcamCaptureState.Running, cameraId: device.CameraId);
                    session.Started.TrySetResult();
                }

                timer.Restart();

                if (device.IsOpen && TryReadSafe(device, out var raw))
                {
                    readFailures = 0;
                    PublishFrame(raw, device.CameraId);
                }
                else
                {
                    readFailures++;

                    if (!device.IsOpen || readFailures >= MaxConsecutiveReadFailures)
                    {
                        ReleaseDevice(ref device);

                        if (!_options.ReconnectEnabled)
                        {
                            SetState(WebcamCaptureState.Faulted, "camera disconnected");
                            return;
                        }

                        SetState(WebcamCaptureState.Reconnecting, "camera disconnected");
                        if (!_sleep(_options.ReconnectInterval, token)) break;
                        continue;
                    }
                }

                var remaining = _options.FrameInterval - timer.Elapsed;
                if (remaining < TimeSpan.Zero) remaining = TimeSpan.Zero;
                if (!_sleep(remaining, token)) break;
            }
        }
        catch (Exception ex)
        {
            _logger.LogError("Webcam capture loop failed: {Error}", ex.GetType().Name);
            SetState(WebcamCaptureState.Faulted, $"unexpected error: {ex.GetType().Name}");
        }
        finally
        {
            // Whatever happened, the camera goes back to the system before we report "done".
            ReleaseDevice(ref device);
            session.Started.TrySetResult();
            session.Done.TrySetResult();
        }
    }

    private IWebcamDevice? OpenDevice(out string? error)
    {
        error = null;
        try
        {
            lock (_probeLock)
            {
                var device = _provider.Open(_options.PreferredCameraId, _options.FrameWidth, _options.FrameHeight);
                if (device is null)
                {
                    error = $"camera {_options.PreferredCameraId} could not be opened";
                }

                return device;
            }
        }
        catch (Exception ex)
        {
            error = $"camera {_options.PreferredCameraId} open failed: {ex.GetType().Name}";
            return null;
        }
    }

    private static bool TryReadSafe(IWebcamDevice device, out WebcamRawFrame raw)
    {
        try
        {
            return device.TryRead(out raw);
        }
        catch (Exception)
        {
            raw = default;
            return false;
        }
    }

    private void ReleaseDevice(ref IWebcamDevice? device)
    {
        var current = device;
        device = null;
        if (current is null) return;

        try
        {
            current.Dispose();
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Releasing webcam failed: {Error}", ex.GetType().Name);
        }
    }

    private void PublishFrame(WebcamRawFrame raw, int cameraId)
    {
        long sequence;
        var now = DateTimeOffset.UtcNow;

        lock (_statusLock)
        {
            sequence = ++_framesCaptured;
            _lastFrameAt = now;
            _frameWidth = raw.Width;
            _frameHeight = raw.Height;
        }

        var frame = new WebcamFrame(raw.Bgr24, raw.Width, raw.Height, cameraId, sequence, now);
        _buffer.Publish(frame);

        var handler = FrameCaptured;
        if (handler is null) return;

        try
        {
            handler(this, new WebcamFrameEventArgs(frame));
        }
        catch (Exception ex)
        {
            _logger.LogWarning("A webcam frame handler threw {Error}; capture continues", ex.GetType().Name);
        }
    }

    // ----------------------------------------------------------------- state

    private void SetState(WebcamCaptureState state, string? error = null, int? cameraId = null)
    {
        WebcamCaptureStatus snapshot;
        bool changed;

        lock (_statusLock)
        {
            changed = _state != state || _lastError != error;
            if (changed)
            {
                _state = state;
                _lastError = error;
                _stateChangedAt = DateTimeOffset.UtcNow;
            }

            _cameraId = state == WebcamCaptureState.Running ? cameraId ?? _cameraId : null;
            snapshot = BuildStatusLocked();
        }

        if (!changed) return;

        if (error is null)
        {
            _logger.LogInformation("Webcam capture state: {State} (camera {CameraId})", state, snapshot.CameraId);
        }
        else
        {
            _logger.LogWarning("Webcam capture state: {State} ({Reason})", state, error);
        }

        var handler = StatusChanged;
        if (handler is null) return;

        try
        {
            handler(this, snapshot);
        }
        catch (Exception ex)
        {
            _logger.LogWarning("A webcam status handler threw {Error}", ex.GetType().Name);
        }
    }

    private WebcamCaptureStatus BuildStatusLocked() => new()
    {
        State = _state,
        CameraId = _cameraId,
        FramesCaptured = _framesCaptured,
        FramesDropped = _buffer.DroppedCount,
        BufferedFrames = _buffer.Count,
        ReconnectAttempts = _reconnectAttempts,
        FrameWidth = _frameWidth,
        FrameHeight = _frameHeight,
        LastFrameAtUtc = _lastFrameAt,
        LastError = _lastError,
        StateChangedAtUtc = _stateChangedAt,
    };

    private IReadOnlyList<WebcamDeviceInfo> CachedWithActiveCamera()
    {
        if (_cachedCameras.Count > 0) return _cachedCameras;

        var id = _options.PreferredCameraId;
        return new[] { new WebcamDeviceInfo(id, $"Camera {id}") };
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
    }

    private static bool DefaultSleep(TimeSpan delay, CancellationToken token)
    {
        if (token.IsCancellationRequested) return false;
        if (delay <= TimeSpan.Zero) return true;

        // WaitOne returns true when the token is cancelled (wakes immediately on Stop).
        return !token.WaitHandle.WaitOne(delay);
    }

    private sealed class Session
    {
        public CancellationTokenSource Cts { get; } = new();

        public TaskCompletionSource Started { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Done { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
