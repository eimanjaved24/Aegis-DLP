namespace EndpointDlp.WebcamPrivacy.Capture;

/// <summary>
/// Small thread-safe buffer between the capture thread and a slower consumer.
/// It can never grow past <see cref="Capacity"/>: when it is full, publishing a
/// new frame drops the OLDEST one. Consumers normally call
/// <see cref="TryTakeLatest"/> which hands back the newest frame and discards
/// anything older, so a slow detector always works on the freshest picture.
///
/// Every frame that is thrown away without being taken is counted in
/// <see cref="DroppedCount"/>.
/// </summary>
public sealed class WebcamFrameBuffer
{
    private readonly object _lock = new();
    private readonly Queue<WebcamFrame> _frames;
    private TaskCompletionSource _signal = NewSignal();
    private long _dropped;
    private bool _closed;

    public WebcamFrameBuffer(int capacity)
    {
        if (capacity < 1) throw new ArgumentOutOfRangeException(nameof(capacity), "capacity must be at least 1");
        Capacity = capacity;
        _frames = new Queue<WebcamFrame>(capacity);
    }

    public int Capacity { get; }

    public int Count
    {
        get { lock (_lock) return _frames.Count; }
    }

    public long DroppedCount
    {
        get { lock (_lock) return _dropped; }
    }

    /// <summary>Adds a frame, dropping the oldest if the buffer is full.</summary>
    public void Publish(WebcamFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);

        TaskCompletionSource old;
        lock (_lock)
        {
            if (_closed) return;

            while (_frames.Count >= Capacity)
            {
                _frames.Dequeue();
                _dropped++;
            }

            _frames.Enqueue(frame);

            old = _signal;
            _signal = NewSignal();
        }

        old.TrySetResult();
    }

    /// <summary>
    /// Removes and returns the newest frame. Any older frames still waiting are
    /// discarded and counted as dropped. Returns false when the buffer is empty.
    /// </summary>
    public bool TryTakeLatest(out WebcamFrame? frame)
    {
        lock (_lock)
        {
            return TakeLatestLocked(out frame);
        }
    }

    /// <summary>
    /// Waits for a frame and takes the newest one (same rules as
    /// <see cref="TryTakeLatest"/>). Returns null if the buffer is closed.
    /// Throws <see cref="OperationCanceledException"/> if cancelled.
    /// </summary>
    public async Task<WebcamFrame?> WaitForFrameAsync(CancellationToken cancellationToken = default)
    {
        while (true)
        {
            Task signal;
            lock (_lock)
            {
                if (_closed) return null;
                if (TakeLatestLocked(out var frame)) return frame;
                signal = _signal.Task;
            }

            await signal.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Drops every buffered frame so no image stays in memory. Not counted as dropped.</summary>
    public void Clear()
    {
        lock (_lock)
        {
            _frames.Clear();
        }
    }

    /// <summary>Clears the buffer, ignores future frames and releases anyone waiting.</summary>
    public void Close()
    {
        TaskCompletionSource signal;
        lock (_lock)
        {
            _closed = true;
            _frames.Clear();
            signal = _signal;
        }

        signal.TrySetResult();
    }

    private bool TakeLatestLocked(out WebcamFrame? frame)
    {
        frame = null;
        if (_frames.Count == 0) return false;

        _dropped += _frames.Count - 1;
        while (_frames.Count > 1)
        {
            _frames.Dequeue();
        }

        frame = _frames.Dequeue();
        return true;
    }

    private static TaskCompletionSource NewSignal() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);
}
