namespace EndpointDlp.WebcamPrivacy.Capture;

/// <summary>A frame as read from a camera, before the service stamps it with a sequence and timestamp.</summary>
/// <param name="Bgr24">Width * Height * 3 bytes, BGR, tightly packed. Owned by the receiver.</param>
public readonly record struct WebcamRawFrame(byte[] Bgr24, int Width, int Height);

/// <summary>
/// The only piece of the capture engine that talks to real hardware. Everything
/// else (pacing, buffering, reconnect, lifecycle) is hardware-independent and is
/// tested with a fake implementation of this interface, so the test suite never
/// needs a physical webcam. <see cref="OpenCvWebcamProvider"/> is the real one.
/// </summary>
public interface IWebcamProvider
{
    /// <summary>
    /// Lists cameras. May briefly open each device to check it, so the service
    /// does not call this while it is capturing.
    /// </summary>
    IReadOnlyList<WebcamDeviceInfo> GetAvailableCameras();

    /// <summary>
    /// Opens a camera. Returns null when it cannot be opened (missing, in use,
    /// permission denied). Implementations may also throw; the service treats a
    /// throw the same as null.
    /// </summary>
    IWebcamDevice? Open(int cameraId, int requestedWidth, int requestedHeight);
}

/// <summary>
/// An open camera. Disposing it MUST release the underlying device so other
/// applications can use it and the camera light goes off.
/// </summary>
public interface IWebcamDevice : IDisposable
{
    int CameraId { get; }

    /// <summary>False once the device is gone (unplugged) or disposed.</summary>
    bool IsOpen { get; }

    /// <summary>Reads one frame. Returns false when no frame could be read.</summary>
    bool TryRead(out WebcamRawFrame frame);
}
