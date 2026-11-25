namespace EndpointDlp.WebcamPrivacy.Capture;

/// <summary>Pixel layout of <see cref="WebcamFrame.Data"/>.</summary>
public enum WebcamPixelFormat
{
    /// <summary>
    /// 8 bits per channel, 3 channels in Blue-Green-Red order, rows packed
    /// top-to-bottom with no padding (stride = width * 3). This is OpenCV's
    /// native layout (CV_8UC3), so a detector can wrap it without conversion.
    /// </summary>
    Bgr24 = 0,
}

/// <summary>
/// One captured camera frame, held in memory only.
///
/// Frame format contract for downstream detectors (YOLO etc.):
///   * <see cref="PixelFormat"/> is always <see cref="WebcamPixelFormat.Bgr24"/>.
///   * <see cref="Data"/> has exactly Width * Height * 3 bytes.
///   * The frame is immutable by convention: several consumers can hold the same
///     instance, so do not write into <see cref="Data"/>. Copy it first if you must.
///   * It is a plain managed array, so there is nothing native to dispose and
///     it stays valid for as long as you hold a reference.
///
/// <see cref="ToString"/> never includes pixel data.
/// </summary>
public sealed class WebcamFrame
{
    public WebcamFrame(byte[] data, int width, int height, int cameraId, long sequence, DateTimeOffset capturedAtUtc)
    {
        ArgumentNullException.ThrowIfNull(data);
        if (width <= 0) throw new ArgumentOutOfRangeException(nameof(width));
        if (height <= 0) throw new ArgumentOutOfRangeException(nameof(height));

        var expected = checked(width * height * 3);
        if (data.Length != expected)
        {
            throw new ArgumentException(
                $"Bgr24 frame of {width}x{height} needs {expected} bytes but got {data.Length}.", nameof(data));
        }

        Data = data;
        Width = width;
        Height = height;
        CameraId = cameraId;
        Sequence = sequence;
        CapturedAtUtc = capturedAtUtc;
    }

    /// <summary>Raw pixels, see the class remarks for the layout.</summary>
    public byte[] Data { get; }

    public int Width { get; }
    public int Height { get; }

    /// <summary>Bytes per image row (no padding).</summary>
    public int Stride => Width * 3;

    public WebcamPixelFormat PixelFormat => WebcamPixelFormat.Bgr24;

    /// <summary>Device index of the camera that produced the frame.</summary>
    public int CameraId { get; }

    /// <summary>1-based, increases by one per captured frame since the service started.</summary>
    public long Sequence { get; }

    /// <summary>When the frame was read from the camera (UTC). Maps to the contract's <c>timestamp</c>.</summary>
    public DateTimeOffset CapturedAtUtc { get; }

    public override string ToString() =>
        $"WebcamFrame #{Sequence} {Width}x{Height} {PixelFormat} camera {CameraId} at {CapturedAtUtc:O}";
}

/// <summary>Payload of <see cref="WebcamCaptureService.FrameCaptured"/>.</summary>
public sealed class WebcamFrameEventArgs : EventArgs
{
    public WebcamFrameEventArgs(WebcamFrame frame)
    {
        Frame = frame ?? throw new ArgumentNullException(nameof(frame));
    }

    public WebcamFrame Frame { get; }
}
