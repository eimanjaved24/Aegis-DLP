using Xunit;

namespace EndpointDlp.WebcamPrivacy.Capture.Tests;

public class WebcamCaptureOptionsTests
{
    [Fact]
    public void Defaults_AreSafeAndMatchTheContract()
    {
        var o = new WebcamCaptureOptions();

        Assert.False(o.Enabled);              // camera is opt-in
        Assert.Equal(0, o.PreferredCameraId);
        Assert.Equal(3, o.CaptureFps);        // default 3 FPS
        Assert.Equal(640, o.FrameWidth);
        Assert.Equal(480, o.FrameHeight);
        Assert.True(o.ReconnectEnabled);
        Assert.Equal(5, o.ReconnectIntervalSeconds);
        Assert.Equal(2, o.BufferSize);
        Assert.Empty(o.Validate());
        Assert.True(o.IsValid);
    }

    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    public void Fps_InsideRange_IsValidAndUnchanged(int fps)
    {
        var o = new WebcamCaptureOptions { CaptureFps = fps };

        Assert.Empty(o.Validate());
        Assert.Equal(fps, o.Normalize().CaptureFps);
    }

    [Theory]
    [InlineData(-4, 2)]
    [InlineData(0, 2)]
    [InlineData(1, 2)]
    [InlineData(11, 10)]
    [InlineData(30, 10)]
    [InlineData(int.MaxValue, 10)]
    [InlineData(int.MinValue, 2)]
    public void Fps_OutsideRange_IsReportedAndClamped(int fps, int expected)
    {
        var o = new WebcamCaptureOptions { CaptureFps = fps };

        Assert.Contains(o.Validate(), e => e.StartsWith("capture_fps"));
        Assert.False(o.IsValid);
        Assert.Equal(expected, o.Normalize().CaptureFps);
    }

    [Theory]
    [InlineData(2, 500)]
    [InlineData(3, 333)]
    [InlineData(4, 250)]
    [InlineData(5, 200)]
    [InlineData(10, 100)]
    public void FrameInterval_MatchesFps(int fps, int expectedMs)
    {
        var o = new WebcamCaptureOptions { CaptureFps = fps };

        Assert.Equal(expectedMs, o.FrameInterval.TotalMilliseconds, 1.0);
    }

    [Fact]
    public void FrameInterval_NeverUsesAnOutOfRangeFps()
    {
        Assert.Equal(100, new WebcamCaptureOptions { CaptureFps = 1000 }.FrameInterval.TotalMilliseconds, 1.0);
        Assert.Equal(500, new WebcamCaptureOptions { CaptureFps = 0 }.FrameInterval.TotalMilliseconds, 1.0);
    }

    [Fact]
    public void EveryInvalidField_IsReportedByName()
    {
        var o = new WebcamCaptureOptions
        {
            PreferredCameraId = -1,
            CaptureFps = 99,
            FrameWidth = 1,
            FrameHeight = 99999,
            ReconnectIntervalSeconds = 0,
            BufferSize = 0,
        };

        var errors = o.Validate();

        Assert.Equal(6, errors.Count);
        foreach (var name in new[] { "preferred_camera_id", "capture_fps", "frame_width", "frame_height", "reconnect_interval", "buffer_size" })
        {
            Assert.Contains(errors, e => e.StartsWith(name));
        }
    }

    [Fact]
    public void Normalize_ClampsEveryField_AndKeepsFlags()
    {
        var o = new WebcamCaptureOptions
        {
            Enabled = true,
            ReconnectEnabled = false,
            PreferredCameraId = 500,
            CaptureFps = 99,
            FrameWidth = 5,
            FrameHeight = 99999,
            ReconnectIntervalSeconds = 99999,
            BufferSize = 500,
        }.Normalize();

        Assert.True(o.Enabled);
        Assert.False(o.ReconnectEnabled);
        Assert.Equal(WebcamCaptureOptions.MaxCameraId, o.PreferredCameraId);
        Assert.Equal(WebcamCaptureOptions.MaxFps, o.CaptureFps);
        Assert.Equal(WebcamCaptureOptions.MinFrameWidth, o.FrameWidth);
        Assert.Equal(WebcamCaptureOptions.MaxFrameHeight, o.FrameHeight);
        Assert.Equal(WebcamCaptureOptions.MaxReconnectIntervalSeconds, o.ReconnectIntervalSeconds);
        Assert.Equal(WebcamCaptureOptions.MaxBufferSize, o.BufferSize);
        Assert.Empty(o.Validate());
    }

    [Fact]
    public void TryParse_ReadsSnakeCaseKeys()
    {
        var json = """
            { "enabled": true, "preferred_camera_id": 1, "capture_fps": 4,
              "frame_width": 320, "frame_height": 240, "reconnect_enabled": false,
              "reconnect_interval": 10, "buffer_size": 3 }
            """;

        var ok = WebcamCaptureOptions.TryParse(json, out var o, out var error);

        Assert.True(ok);
        Assert.Null(error);
        Assert.True(o.Enabled);
        Assert.Equal(1, o.PreferredCameraId);
        Assert.Equal(4, o.CaptureFps);
        Assert.Equal(320, o.FrameWidth);
        Assert.Equal(240, o.FrameHeight);
        Assert.False(o.ReconnectEnabled);
        Assert.Equal(10, o.ReconnectIntervalSeconds);
        Assert.Equal(3, o.BufferSize);
    }

    [Fact]
    public void TryParse_MissingKeys_KeepDefaults()
    {
        var ok = WebcamCaptureOptions.TryParse("""{ "enabled": true }""", out var o, out _);

        Assert.True(ok);
        Assert.True(o.Enabled);
        Assert.Equal(3, o.CaptureFps);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("{ not json")]
    [InlineData("""{ "capture_fps": "fast" }""")]
    [InlineData("null")]
    public void TryParse_BadInput_ReturnsFalseAndSafeDefaults(string? json)
    {
        var ok = WebcamCaptureOptions.TryParse(json, out var o, out var error);

        Assert.False(ok);
        Assert.NotNull(error);
        Assert.False(o.Enabled); // a broken policy must never switch the camera on
    }
}
