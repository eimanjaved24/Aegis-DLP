using EndpointDlp.WebcamPrivacy.Capture;
using OpenCvSharp;

namespace EndpointDlp.WebcamPrivacy.LiveDemo;

/// <summary>Stands in for a camera by repeating one picture (--image). Lets the whole
/// pipeline be checked on a machine with no webcam connected.</summary>
internal sealed class ImageWebcamProvider : IWebcamProvider
{
    private readonly byte[] _bgr;
    private readonly int _width, _height;

    public ImageWebcamProvider(string path)
    {
        using var mat = Cv2.ImRead(path, ImreadModes.Color);
        if (mat.Empty()) throw new ArgumentException($"Not a readable picture: {path}");
        _width = mat.Width;
        _height = mat.Height;
        _bgr = new byte[_width * _height * 3];
        System.Runtime.InteropServices.Marshal.Copy(mat.Data, _bgr, 0, _bgr.Length);
    }

    public IReadOnlyList<WebcamDeviceInfo> GetAvailableCameras() => [];

    public IWebcamDevice? Open(int cameraId, int requestedWidth, int requestedHeight) => new Device(this, cameraId);

    private sealed class Device(ImageWebcamProvider owner, int cameraId) : IWebcamDevice
    {
        public int CameraId => cameraId;
        public bool IsOpen { get; private set; } = true;

        public bool TryRead(out WebcamRawFrame frame)
        {
            frame = new WebcamRawFrame((byte[])owner._bgr.Clone(), owner._width, owner._height);
            return IsOpen;
        }

        public void Dispose() => IsOpen = false;
    }
}
