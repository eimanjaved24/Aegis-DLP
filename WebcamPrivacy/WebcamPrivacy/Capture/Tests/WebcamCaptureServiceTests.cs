using Xunit;
using static EndpointDlp.WebcamPrivacy.Capture.Tests.TestHelpers;

namespace EndpointDlp.WebcamPrivacy.Capture.Tests;

public class WebcamCaptureLifecycleTests
{
    [Fact]
    public async Task Disabled_NeverOpensTheCamera()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, new WebcamCaptureOptions { Enabled = false }, out _);

        var status = await service.StartAsync();

        Assert.Equal(WebcamCaptureState.Disabled, status.State);
        Assert.Equal(0, provider.OpenCalls);
        Assert.Equal(0, provider.OpenDevices);
        Assert.False(status.CameraInUse);
    }

    [Fact]
    public void BeforeStart_StateReflectsPolicy()
    {
        var provider = new FakeWebcamProvider();

        using var off = NewService(provider, new WebcamCaptureOptions { Enabled = false }, out _);
        using var on = NewService(provider, Enabled(), out _);

        Assert.Equal(WebcamCaptureState.Disabled, off.GetStatus().State);
        Assert.Equal(WebcamCaptureState.Stopped, on.GetStatus().State);
        Assert.Equal(0, provider.OpenCalls);
    }

    [Fact]
    public async Task Start_OpensCamera_CapturesFrames_StopReleasesCamera()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);

        var status = await service.StartAsync();

        Assert.Equal(WebcamCaptureState.Running, status.State);
        Assert.True(status.CameraInUse);
        Assert.Equal(0, status.CameraId);
        Assert.Equal(1, provider.OpenDevices);
        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured >= 3));

        await service.StopAsync();

        var after = service.GetStatus();
        Assert.Equal(WebcamCaptureState.Stopped, after.State);
        Assert.False(after.CameraInUse);
        Assert.Null(after.CameraId);
        Assert.Equal(0, provider.OpenDevices);          // camera really released
        Assert.True(provider.LastDevice.Disposed);
        Assert.Equal(0, after.BufferedFrames);          // no frames left in memory
    }

    [Fact]
    public async Task StartTwice_OpensCameraOnlyOnce()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);

        await service.StartAsync();
        var second = await service.StartAsync();

        Assert.Equal(WebcamCaptureState.Running, second.State);
        Assert.Equal(1, provider.OpenCalls);
    }

    [Fact]
    public async Task Stop_WhenNeverStarted_DoesNothing()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);

        await service.StopAsync();

        Assert.Equal(WebcamCaptureState.Stopped, service.GetStatus().State);
        Assert.Equal(0, provider.OpenCalls);
    }

    [Fact]
    public async Task StopTwice_IsSafe()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        await service.StartAsync();

        await service.StopAsync();
        await service.StopAsync();

        Assert.Equal(0, provider.OpenDevices);
    }

    [Fact]
    public async Task Restart_AfterStop_OpensCameraAgain()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);

        await service.StartAsync();
        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured >= 3));
        await service.StopAsync();

        var sequences = new List<long>();
        service.FrameCaptured += (_, e) => { lock (sequences) sequences.Add(e.Frame.Sequence); };
        var status = await service.StartAsync();

        Assert.Equal(WebcamCaptureState.Running, status.State);
        Assert.Equal(2, provider.OpenCalls);
        Assert.Equal(1, provider.OpenDevices);
        // Counters restart with the new run: sequence numbers begin again at 1.
        Assert.True(await WaitUntil(() => { lock (sequences) return sequences.Count >= 1; }));
        lock (sequences) Assert.Equal(1, sequences[0]);
    }

    [Fact]
    public async Task StatusChanged_ReportsStartingRunningStopping_Stopped()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        var states = RecordStates(service);

        await service.StartAsync();
        await service.StopAsync();

        lock (states)
        {
            Assert.Equal(
                new[] { WebcamCaptureState.Starting, WebcamCaptureState.Running, WebcamCaptureState.Stopping, WebcamCaptureState.Stopped },
                states.ToArray());
        }
    }

    [Fact]
    public async Task OutOfRangeOptions_AreClampedNotTrusted()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(o => o with { CaptureFps = 500, BufferSize = 0 }), out _);

        Assert.Equal(WebcamCaptureOptions.MaxFps, service.Options.CaptureFps);
        Assert.Equal(1, service.Options.BufferSize);
        await service.StartAsync(); // must still work
        Assert.Equal(WebcamCaptureState.Running, service.GetStatus().State);
    }
}

public class WebcamCapturePacingTests
{
    [Theory]
    [InlineData(2, 500)]
    [InlineData(3, 333)]
    [InlineData(5, 200)]
    public async Task FramePacing_MatchesConfiguredFps(int fps, int expectedMs)
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(o => o with { CaptureFps = fps }), out var clock);

        await service.StartAsync();
        Assert.True(await WaitUntil(() => clock.Sleeps.Count >= 5));
        await service.StopAsync();

        // Each wait is "frame interval minus the time the read took": never over
        // the interval, and only a little under it (fake reads are instant, the
        // first pass is allowed extra slack for JIT warm-up).
        foreach (var sleep in clock.Sleeps.Take(5))
        {
            Assert.InRange(sleep.TotalMilliseconds, Math.Max(0, expectedMs - 150), expectedMs + 0.5);
        }
    }

    [Fact]
    public async Task DefaultRate_IsThreeFps()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out var clock);

        await service.StartAsync();
        Assert.True(await WaitUntil(() => clock.Sleeps.Count >= 1));

        Assert.Equal(3, service.Options.CaptureFps);
        Assert.InRange(clock.Sleeps[0].TotalMilliseconds, 100, 334);
    }
}

public class WebcamCaptureCancellationTests
{
    [Fact]
    public async Task StartAsync_WithAlreadyCancelledToken_NeverTouchesTheCamera()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.StartAsync(cts.Token));

        Assert.Equal(0, provider.OpenCalls);
        Assert.Equal(0, provider.OpenDevices);
    }

    [Fact]
    public async Task Stop_InterruptsALongReconnectWait_Promptly()
    {
        // Uses the REAL wait (no fake clock): camera missing + 5 minute reconnect
        // interval. Stop must cancel that wait immediately instead of sitting in it.
        var provider = new FakeWebcamProvider { Available = false };
        await using var service = new WebcamCaptureService(
            Enabled(o => o with { ReconnectIntervalSeconds = 300 }), provider);

        var status = await service.StartAsync();
        Assert.Equal(WebcamCaptureState.Reconnecting, status.State);

        var timer = System.Diagnostics.Stopwatch.StartNew();
        await service.StopAsync();

        Assert.True(timer.Elapsed < TimeSpan.FromSeconds(3), $"stop took {timer.Elapsed}");
        Assert.Equal(WebcamCaptureState.Stopped, service.GetStatus().State);
    }

    [Fact]
    public async Task Stop_InterruptsNormalCaptureWait_Promptly()
    {
        var provider = new FakeWebcamProvider();
        await using var service = new WebcamCaptureService(Enabled(o => o with { CaptureFps = 2 }), provider);
        await service.StartAsync();

        var timer = System.Diagnostics.Stopwatch.StartNew();
        await service.StopAsync();

        Assert.True(timer.Elapsed < TimeSpan.FromSeconds(3), $"stop took {timer.Elapsed}");
        Assert.Equal(0, provider.OpenDevices);
    }

    [Fact]
    public async Task WaitForFrame_CanBeCancelled()
    {
        var provider = new FakeWebcamProvider { Available = false };
        await using var service = NewService(provider, Enabled(), out _);
        using var cts = new CancellationTokenSource(50);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.WaitForFrameAsync(cts.Token));
    }
}

public class WebcamCaptureFrameFlowTests
{
    [Fact]
    public async Task FrameCaptured_RaisesEvents_WithMetadata()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        var frames = new List<WebcamFrame>();
        service.FrameCaptured += (_, e) => { lock (frames) frames.Add(e.Frame); };
        var before = DateTimeOffset.UtcNow;

        await service.StartAsync();
        Assert.True(await WaitUntil(() => { lock (frames) return frames.Count >= 4; }));
        await service.StopAsync();

        lock (frames)
        {
            var snapshot = frames.ToArray();
            for (var i = 0; i < snapshot.Length; i++)
            {
                var f = snapshot[i];
                Assert.Equal(i + 1, f.Sequence);                    // 1,2,3... no gaps in the event stream
                Assert.Equal(0, f.CameraId);
                Assert.Equal(WebcamPixelFormat.Bgr24, f.PixelFormat);
                Assert.Equal(FakeWebcamProvider.FrameWidth * FakeWebcamProvider.FrameHeight * 3, f.Data.Length);
                Assert.True(f.CapturedAtUtc >= before);
                Assert.Equal(TimeSpan.Zero, f.CapturedAtUtc.Offset); // UTC
            }
        }
    }

    [Fact]
    public async Task ThrowingFrameHandler_DoesNotStopCapture()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        service.FrameCaptured += (_, _) => throw new InvalidOperationException("consumer bug");

        await service.StartAsync();

        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured >= 5));
        Assert.Equal(WebcamCaptureState.Running, service.GetStatus().State);
    }

    [Fact]
    public async Task WaitForFrame_ReturnsNewFrames()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        await service.StartAsync();

        var frame = await service.WaitForFrameAsync().WaitAsync(TimeSpan.FromSeconds(5));

        Assert.NotNull(frame);
        Assert.Equal(FakeWebcamProvider.FrameWidth, frame!.Width);
    }

    [Fact]
    public async Task BufferNeverExceedsConfiguredSize_WhenNobodyConsumes()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(o => o with { BufferSize = 2 }), out _);

        await service.StartAsync();
        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured >= 30));
        var status = service.GetStatus();

        Assert.True(status.BufferedFrames <= 2, $"buffered {status.BufferedFrames}");
        Assert.True(status.FramesDropped >= status.FramesCaptured - 2 - 1,
            $"captured {status.FramesCaptured}, dropped {status.FramesDropped}");
    }

    [Fact]
    public async Task SlowConsumer_OnlyGetsTheNewestFrame_AndOlderOnesAreDropped()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(o => o with { BufferSize = 5 }), out _);

        await service.StartAsync();
        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured >= 20)); // consumer "busy" meanwhile

        Assert.True(service.TryTakeLatestFrame(out var frame));
        var capturedNow = service.GetStatus().FramesCaptured;

        // Newest at the time of the take: not an old frame from 20 captures ago.
        Assert.InRange(frame!.Sequence, 20, capturedNow);
        Assert.True(service.GetStatus().FramesDropped > 0);
    }

    [Fact]
    public async Task TryTakeLatestFrame_WhenNothingCaptured_ReturnsFalse()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);

        Assert.False(service.TryTakeLatestFrame(out var frame));
        Assert.Null(frame);
    }

    [Fact]
    public async Task Status_ReportsCountersAndFrameSize()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        await service.StartAsync();
        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured >= 2));

        var status = service.GetStatus();

        Assert.Equal(FakeWebcamProvider.FrameWidth, status.FrameWidth);
        Assert.Equal(FakeWebcamProvider.FrameHeight, status.FrameHeight);
        Assert.NotNull(status.LastFrameAtUtc);
        Assert.Null(status.LastError);
    }
}

public class WebcamCaptureDisconnectTests
{
    [Fact]
    public async Task Disconnect_ReleasesCamera_ThenReconnects_WhenCameraReturns()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        var states = RecordStates(service);
        await service.StartAsync();
        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured >= 2));
        var first = provider.LastDevice;

        provider.Available = false;   // camera cannot be re-opened yet
        first.Connected = false;      // unplug

        Assert.True(await WaitUntil(() => Has(states, WebcamCaptureState.Reconnecting)));
        Assert.True(await WaitUntil(() => first.Disposed));            // old handle released
        Assert.True(await WaitUntil(() => provider.OpenDevices == 0));
        Assert.NotNull(service.GetStatus().LastError);                 // the reason is reported while retrying

        var capturedBefore = service.GetStatus().FramesCaptured;
        provider.Available = true;    // plug back in

        Assert.True(await WaitUntil(() => service.GetStatus().State == WebcamCaptureState.Running));
        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured > capturedBefore));
        Assert.True(provider.OpenCalls >= 2);
        Assert.NotSame(first, provider.LastDevice);                    // a fresh handle
        Assert.True(service.GetStatus().ReconnectAttempts >= 1);
        Assert.Equal(1, provider.OpenDevices);
    }

    [Fact]
    public async Task Disconnect_WithReconnectDisabled_Faults_AndStopsTrying()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(o => o with { ReconnectEnabled = false }), out _);
        await service.StartAsync();
        var device = provider.LastDevice;

        device.Connected = false;

        Assert.True(await WaitUntil(() => service.GetStatus().State == WebcamCaptureState.Faulted));
        Assert.True(device.Disposed);
        Assert.Equal(0, provider.OpenDevices);
        Assert.Equal("camera disconnected", service.GetStatus().LastError);
        await Task.Delay(100);
        Assert.Equal(1, provider.OpenCalls); // never tried again
    }

    [Fact]
    public async Task InitialOpenFailure_WithReconnect_KeepsRetrying_ThenRuns()
    {
        var provider = new FakeWebcamProvider { Available = false };
        await using var service = NewService(provider, Enabled(), out _);

        var first = await service.StartAsync();

        Assert.Equal(WebcamCaptureState.Reconnecting, first.State);
        Assert.NotNull(first.LastError);
        Assert.True(await WaitUntil(() => provider.OpenCalls >= 3));   // keeps retrying

        provider.Available = true;

        Assert.True(await WaitUntil(() => service.GetStatus().State == WebcamCaptureState.Running));
        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured >= 1));
        Assert.Null(service.GetStatus().LastError);
    }

    [Fact]
    public async Task InitialOpenFailure_WithoutReconnect_FaultsImmediately()
    {
        var provider = new FakeWebcamProvider { Available = false };
        await using var service = NewService(provider, Enabled(o => o with { ReconnectEnabled = false }), out _);

        var status = await service.StartAsync();

        Assert.Equal(WebcamCaptureState.Faulted, status.State);
        Assert.NotNull(status.LastError);
        Assert.Equal(1, provider.OpenCalls);
        Assert.Equal(0, provider.OpenDevices);
    }

    [Fact]
    public async Task Faulted_CanBeRestartedAfterTheCameraReturns()
    {
        var provider = new FakeWebcamProvider { Available = false };
        await using var service = NewService(provider, Enabled(o => o with { ReconnectEnabled = false }), out _);
        await service.StartAsync();
        Assert.Equal(WebcamCaptureState.Faulted, service.GetStatus().State);

        provider.Available = true;
        var status = await service.StartAsync();

        Assert.Equal(WebcamCaptureState.Running, status.State);
    }

    [Fact]
    public async Task ReconnectWait_UsesTheConfiguredInterval()
    {
        var provider = new FakeWebcamProvider { Available = false };
        await using var service = NewService(provider, Enabled(o => o with { ReconnectIntervalSeconds = 7 }), out var clock);

        await service.StartAsync();
        Assert.True(await WaitUntil(() => clock.Sleeps.Count >= 3));

        Assert.All(clock.Sleeps.Take(3), s => Assert.Equal(TimeSpan.FromSeconds(7), s));
    }

    [Fact]
    public async Task ProviderThatThrowsOnOpen_IsTreatedAsUnavailable_NotACrash()
    {
        var provider = new FakeWebcamProvider { ThrowOnOpen = true };
        await using var service = NewService(provider, Enabled(), out _);

        var status = await service.StartAsync();

        Assert.Equal(WebcamCaptureState.Reconnecting, status.State);
        Assert.Contains("InvalidOperationException", status.LastError);

        provider.ThrowOnOpen = false;
        Assert.True(await WaitUntil(() => service.GetStatus().State == WebcamCaptureState.Running));
    }

    [Fact]
    public async Task ReadsThatThrow_AreTreatedAsFailedReads_ThenTriggerReconnect()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        var states = RecordStates(service);
        await service.StartAsync();
        provider.Available = false;

        provider.LastDevice.ThrowOnRead = true;

        Assert.True(await WaitUntil(() => Has(states, WebcamCaptureState.Reconnecting)));
        Assert.True(await WaitUntil(() => provider.OpenDevices == 0));
    }

    [Fact]
    public async Task ShortGlitch_BelowThreshold_DoesNotReconnect()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        var states = RecordStates(service);
        await service.StartAsync();
        var device = provider.LastDevice;

        device.FailNextReads = WebcamCaptureService.MaxConsecutiveReadFailures - 1;
        Assert.True(await WaitUntil(() => device.FailNextReads == 0));
        var captured = service.GetStatus().FramesCaptured;

        Assert.True(await WaitUntil(() => service.GetStatus().FramesCaptured > captured));
        Assert.False(Has(states, WebcamCaptureState.Reconnecting));
        Assert.Equal(1, provider.OpenCalls);
    }

    [Fact]
    public async Task LongGlitch_AtThreshold_TriggersReconnect()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        var states = RecordStates(service);
        await service.StartAsync();

        provider.LastDevice.FailNextReads = WebcamCaptureService.MaxConsecutiveReadFailures;

        Assert.True(await WaitUntil(() => Has(states, WebcamCaptureState.Reconnecting)));
        Assert.True(await WaitUntil(() => provider.OpenCalls >= 2 && service.GetStatus().State == WebcamCaptureState.Running));
    }
}

public class WebcamCaptureDisposalTests
{
    [Fact]
    public async Task Dispose_WhileRunning_ReleasesTheCamera()
    {
        var provider = new FakeWebcamProvider();
        var service = NewService(provider, Enabled(), out _);
        await service.StartAsync();
        Assert.Equal(1, provider.OpenDevices);

        service.Dispose();

        Assert.Equal(0, provider.OpenDevices);
        Assert.True(provider.LastDevice.Disposed);
    }

    [Fact]
    public async Task DisposeAsync_IsIdempotent()
    {
        var provider = new FakeWebcamProvider();
        var service = NewService(provider, Enabled(), out _);
        await service.StartAsync();

        await service.DisposeAsync();
        await service.DisposeAsync();
        service.Dispose();

        Assert.Equal(0, provider.OpenDevices);
    }

    [Fact]
    public async Task AfterDispose_StartThrows_AndStopIsHarmless()
    {
        var provider = new FakeWebcamProvider();
        var service = NewService(provider, Enabled(), out _);
        await service.DisposeAsync();

        await Assert.ThrowsAsync<ObjectDisposedException>(() => service.StartAsync());
        await service.StopAsync();
        Assert.Throws<ObjectDisposedException>(() => service.GetAvailableCameras());
        Assert.Equal(0, provider.OpenCalls);
    }

    [Fact]
    public async Task Dispose_ReleasesConsumersWaitingForFrames()
    {
        var provider = new FakeWebcamProvider { Available = false };
        var service = NewService(provider, Enabled(), out _);
        await service.StartAsync();
        var waiting = service.WaitForFrameAsync();

        await service.DisposeAsync();

        Assert.Null(await waiting.WaitAsync(TimeSpan.FromSeconds(5)));
    }

    [Fact]
    public async Task Dispose_WhileReconnecting_StopsTheThread()
    {
        var provider = new FakeWebcamProvider { Available = false };
        var service = NewService(provider, Enabled(), out _);
        await service.StartAsync();

        await service.DisposeAsync();
        var opens = provider.OpenCalls;
        await Task.Delay(100);

        Assert.Equal(opens, provider.OpenCalls); // nothing keeps probing after dispose
    }
}

public class WebcamCaptureDiscoveryTests
{
    [Fact]
    public void GetAvailableCameras_ListsProviderDevices()
    {
        var provider = new FakeWebcamProvider();
        provider.Cameras.Add(new WebcamDeviceInfo(1, "Fake camera 1"));
        using var service = NewService(provider, Enabled(), out _);

        var cameras = service.GetAvailableCameras();

        Assert.Equal(new[] { 0, 1 }, cameras.Select(c => c.Id).ToArray());
        Assert.Equal(1, provider.EnumerateCalls);
    }

    [Fact]
    public async Task GetAvailableCameras_WhileCapturing_DoesNotTouchHardware()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(), out _);
        service.GetAvailableCameras();           // idle scan fills the cache
        await service.StartAsync();

        var cameras = service.GetAvailableCameras();

        Assert.Single(cameras);
        Assert.Equal(1, provider.EnumerateCalls); // no second scan while the camera is in use
    }

    [Fact]
    public async Task GetAvailableCameras_WhileCapturing_WithoutPriorScan_StillIncludesActiveCamera()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(o => o with { PreferredCameraId = 2 }), out _);
        await service.StartAsync();

        var cameras = service.GetAvailableCameras();

        Assert.Equal(2, Assert.Single(cameras).Id);
        Assert.Equal(0, provider.EnumerateCalls);
    }

    [Fact]
    public void GetAvailableCameras_WhenProviderThrows_ReturnsEmpty()
    {
        var provider = new ThrowingEnumerationProvider();
        using var service = new WebcamCaptureService(Enabled(), provider);

        Assert.Empty(service.GetAvailableCameras());
    }

    [Fact]
    public async Task Camera_UsedIsThePreferredCameraId()
    {
        var provider = new FakeWebcamProvider();
        await using var service = NewService(provider, Enabled(o => o with { PreferredCameraId = 3 }), out _);

        var status = await service.StartAsync();

        Assert.Equal(3, status.CameraId);
        Assert.Equal(3, provider.LastDevice.CameraId);
    }

    private sealed class ThrowingEnumerationProvider : IWebcamProvider
    {
        public IReadOnlyList<WebcamDeviceInfo> GetAvailableCameras() => throw new InvalidOperationException("no");
        public IWebcamDevice? Open(int cameraId, int requestedWidth, int requestedHeight) => null;
    }
}
