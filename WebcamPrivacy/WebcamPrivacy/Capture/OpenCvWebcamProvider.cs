using System.Runtime.InteropServices;
using OpenCvSharp;

namespace EndpointDlp.WebcamPrivacy.Capture;

/// <summary>
/// Real camera access through OpenCvSharp. This is the ONLY file in the module
/// that references OpenCV. Frames are copied into managed arrays and every
/// native Mat is disposed immediately, so no native image memory outlives a read.
///
/// Backend: tries DirectShow first (the most predictable on Windows for plain
/// USB/laptop webcams), then OpenCV's default backend.
///
/// NOT VERIFIED on real hardware by the author (no Windows machine or camera was
/// available). Run the manual check in README.md before relying on it.
/// </summary>
public sealed class OpenCvWebcamProvider : IWebcamProvider
{
    private readonly int _probeCount;

    /// <param name="probeCount">How many device indexes (0..probeCount-1) discovery tries.</param>
    public OpenCvWebcamProvider(int probeCount = 6)
    {
        _probeCount = Math.Clamp(probeCount, 1, WebcamCaptureOptions.MaxCameraId + 1);
    }

    public IReadOnlyList<WebcamDeviceInfo> GetAvailableCameras()
    {
        var cameras = new List<WebcamDeviceInfo>();

        for (var index = 0; index < _probeCount; index++)
        {
            try
            {
                using var capture = OpenCapture(index);
                if (capture is null) continue;

                cameras.Add(new WebcamDeviceInfo(
                    index,
                    $"Camera {index}",
                    capture.FrameWidth > 0 ? capture.FrameWidth : null,
                    capture.FrameHeight > 0 ? capture.FrameHeight : null));
            }
            catch (Exception)
            {
                // A driver that throws for one index must not hide the others.
            }
        }

        return cameras;
    }

    public IWebcamDevice? Open(int cameraId, int requestedWidth, int requestedHeight)
    {
        var capture = OpenCapture(cameraId);
        if (capture is null) return null;

        try
        {
            capture.Set(VideoCaptureProperties.FrameWidth, requestedWidth);
            capture.Set(VideoCaptureProperties.FrameHeight, requestedHeight);

            // Ask the driver to keep only the newest frame so a 2-5 FPS reader
            // does not get stale queued pictures. Not every backend honors it.
            capture.Set(VideoCaptureProperties.BufferSize, 1);

            return new OpenCvWebcamDevice(cameraId, capture, requestedWidth, requestedHeight);
        }
        catch
        {
            capture.Dispose();
            throw;
        }
    }

    private static VideoCapture? OpenCapture(int index)
    {
        foreach (var api in new[] { VideoCaptureAPIs.DSHOW, VideoCaptureAPIs.ANY })
        {
            var capture = new VideoCapture(index, api);
            if (capture.IsOpened()) return capture;
            capture.Dispose();
        }

        return null;
    }
}

internal sealed class OpenCvWebcamDevice : IWebcamDevice
{
    private readonly VideoCapture _capture;
    private readonly int _width;
    private readonly int _height;
    private bool _disposed;

    public OpenCvWebcamDevice(int cameraId, VideoCapture capture, int width, int height)
    {
        CameraId = cameraId;
        _capture = capture;
        _width = width;
        _height = height;
    }

    public int CameraId { get; }

    public bool IsOpen => !_disposed && !_capture.IsDisposed && _capture.IsOpened();

    public bool TryRead(out WebcamRawFrame frame)
    {
        frame = default;
        if (!IsOpen) return false;

        // A new Mat per read, disposed below, so no picture stays in native
        // memory between reads. (Mat.Release() disposes the wrapper in
        // OpenCvSharp 4: reusing one released Mat made every read after the
        // first throw ObjectDisposedException, and the camera was reported
        // disconnected after five.)
        using var mat = new Mat();
        Mat? resized = null;
        try
        {
            if (!_capture.Read(mat) || mat.Empty()) return false;

            // 8-bit, 3 channels = 3 bytes per pixel (BGR, what VideoCapture returns by default).
            if (mat.Channels() != 3 || mat.ElemSize() != 3) return false;

            var source = mat;
            if (source.Width != _width || source.Height != _height)
            {
                resized = new Mat();
                Cv2.Resize(source, resized, new Size(_width, _height));
                source = resized;
            }

            var length = checked(source.Width * source.Height * 3);
            var data = new byte[length];

            if (source.IsContinuous())
            {
                Marshal.Copy(source.Data, data, 0, length);
            }
            else
            {
                using var continuous = source.Clone();
                Marshal.Copy(continuous.Data, data, 0, length);
            }

            frame = new WebcamRawFrame(data, source.Width, source.Height);
            return true;
        }
        finally
        {
            resized?.Dispose();
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        try { _capture.Release(); } catch { /* releasing a vanished device can throw */ }
        _capture.Dispose();
    }
}
