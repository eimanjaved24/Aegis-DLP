namespace EndpointDlp.WebcamPrivacy.Capture;

/// <summary>Lifecycle state of a <see cref="WebcamCaptureService"/>.</summary>
public enum WebcamCaptureState
{
    /// <summary>Configured off (<c>enabled = false</c>). The camera is never opened.</summary>
    Disabled,

    /// <summary>Enabled but not started (or stopped). The camera is released.</summary>
    Stopped,

    /// <summary>Start requested, first camera open in progress.</summary>
    Starting,

    /// <summary>Camera open and frames are being captured.</summary>
    Running,

    /// <summary>Camera is gone (unplugged, busy, driver error); retrying every reconnect interval. Camera released.</summary>
    Reconnecting,

    /// <summary>Stop requested, waiting for the capture thread to release the camera.</summary>
    Stopping,

    /// <summary>Capture ended because of an error and will not retry on its own. Camera released.</summary>
    Faulted,
}

/// <summary>
/// Point-in-time snapshot of the capture engine. Contains counters and short
/// error messages only, never image data.
/// </summary>
public sealed record WebcamCaptureStatus
{
    public WebcamCaptureState State { get; init; }

    /// <summary>Camera currently held open, or null when no camera is held.</summary>
    public int? CameraId { get; init; }

    /// <summary>True only while <see cref="State"/> is Running (the camera is actually in use).</summary>
    public bool CameraInUse => State == WebcamCaptureState.Running;

    /// <summary>Frames captured since the last start.</summary>
    public long FramesCaptured { get; init; }

    /// <summary>Frames discarded before any consumer took them (buffer full, or older than the newest).</summary>
    public long FramesDropped { get; init; }

    /// <summary>Frames currently waiting in the buffer.</summary>
    public int BufferedFrames { get; init; }

    /// <summary>Times the camera was re-opened (or re-tried) after the first attempt, since the last start.</summary>
    public int ReconnectAttempts { get; init; }

    /// <summary>Size of the most recent frame.</summary>
    public int? FrameWidth { get; init; }
    public int? FrameHeight { get; init; }

    public DateTimeOffset? LastFrameAtUtc { get; init; }

    /// <summary>Why the camera is unavailable or capture faulted. Null when healthy.</summary>
    public string? LastError { get; init; }

    public DateTimeOffset StateChangedAtUtc { get; init; }
}
