using Xunit;

namespace EndpointDlp.WebcamPrivacy.Capture.Tests;

public class WebcamFrameBufferTests
{
    private static WebcamFrame Frame(long sequence) =>
        new(new byte[2 * 2 * 3], 2, 2, cameraId: 0, sequence, DateTimeOffset.UtcNow);

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void Capacity_BelowOne_Throws(int capacity)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new WebcamFrameBuffer(capacity));
    }

    [Fact]
    public void Publish_NeverExceedsCapacity_AndDropsOldest()
    {
        var buffer = new WebcamFrameBuffer(3);

        for (var i = 1; i <= 10; i++) buffer.Publish(Frame(i));

        Assert.Equal(3, buffer.Count);
        Assert.Equal(7, buffer.DroppedCount); // 10 published, 3 kept
        Assert.True(buffer.TryTakeLatest(out var newest));
        Assert.Equal(10, newest!.Sequence);
    }

    [Fact]
    public void TryTakeLatest_ReturnsNewest_AndCountsOlderAsDropped()
    {
        var buffer = new WebcamFrameBuffer(5);
        buffer.Publish(Frame(1));
        buffer.Publish(Frame(2));
        buffer.Publish(Frame(3));

        Assert.True(buffer.TryTakeLatest(out var frame));

        Assert.Equal(3, frame!.Sequence);
        Assert.Equal(0, buffer.Count);
        Assert.Equal(2, buffer.DroppedCount);
    }

    [Fact]
    public void TryTakeLatest_WhenEmpty_ReturnsFalse()
    {
        var buffer = new WebcamFrameBuffer(2);

        Assert.False(buffer.TryTakeLatest(out var frame));
        Assert.Null(frame);
        Assert.Equal(0, buffer.DroppedCount);
    }

    [Fact]
    public void FrameThatWasTaken_IsNotCountedAsDropped()
    {
        var buffer = new WebcamFrameBuffer(1);

        buffer.Publish(Frame(1));
        Assert.True(buffer.TryTakeLatest(out _));
        buffer.Publish(Frame(2));
        Assert.True(buffer.TryTakeLatest(out _));

        Assert.Equal(0, buffer.DroppedCount);
    }

    [Fact]
    public void Clear_EmptiesBuffer_WithoutCountingDrops()
    {
        var buffer = new WebcamFrameBuffer(3);
        buffer.Publish(Frame(1));
        buffer.Publish(Frame(2));

        buffer.Clear();

        Assert.Equal(0, buffer.Count);
        Assert.Equal(0, buffer.DroppedCount);
    }

    [Fact]
    public async Task WaitForFrame_ReturnsFrameAlreadyBuffered()
    {
        var buffer = new WebcamFrameBuffer(2);
        buffer.Publish(Frame(7));

        var frame = await buffer.WaitForFrameAsync();

        Assert.Equal(7, frame!.Sequence);
    }

    [Fact]
    public async Task WaitForFrame_CompletesWhenFrameIsPublished()
    {
        var buffer = new WebcamFrameBuffer(2);
        var waiting = buffer.WaitForFrameAsync();
        Assert.False(waiting.IsCompleted);

        buffer.Publish(Frame(1));

        var frame = await waiting.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, frame!.Sequence);
    }

    [Fact]
    public async Task WaitForFrame_Cancellation_Throws()
    {
        var buffer = new WebcamFrameBuffer(2);
        using var cts = new CancellationTokenSource();
        var waiting = buffer.WaitForFrameAsync(cts.Token);

        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
    }

    [Fact]
    public async Task Close_ReleasesWaiters_WithNull_AndIgnoresLaterFrames()
    {
        var buffer = new WebcamFrameBuffer(2);
        var waiting = buffer.WaitForFrameAsync();

        buffer.Close();

        Assert.Null(await waiting.WaitAsync(TimeSpan.FromSeconds(5)));
        buffer.Publish(Frame(1));
        Assert.Equal(0, buffer.Count);
    }

    [Fact]
    public async Task ConcurrentPublishAndTake_NeverExceedsCapacity()
    {
        var buffer = new WebcamFrameBuffer(4);
        var stop = false;
        var maxSeen = 0;

        var producer = Task.Run(() =>
        {
            for (long i = 1; i <= 20000; i++) buffer.Publish(Frame(i));
            stop = true;
        });
        var consumer = Task.Run(() =>
        {
            while (!stop)
            {
                maxSeen = Math.Max(maxSeen, buffer.Count);
                buffer.TryTakeLatest(out _);
            }
        });

        await Task.WhenAll(producer, consumer).WaitAsync(TimeSpan.FromSeconds(30));

        Assert.True(maxSeen <= 4);
    }
}

public class WebcamFrameTests
{
    [Fact]
    public void Constructor_RejectsWrongSizedData()
    {
        Assert.Throws<ArgumentException>(() =>
            new WebcamFrame(new byte[10], 2, 2, 0, 1, DateTimeOffset.UtcNow));
    }

    [Fact]
    public void Properties_DescribeBgr24Layout()
    {
        var frame = new WebcamFrame(new byte[4 * 3 * 3], 4, 3, cameraId: 1, sequence: 9, DateTimeOffset.UtcNow);

        Assert.Equal(WebcamPixelFormat.Bgr24, frame.PixelFormat);
        Assert.Equal(12, frame.Stride);
        Assert.Equal(1, frame.CameraId);
        Assert.Equal(9, frame.Sequence);
    }

    [Fact]
    public void ToString_DoesNotContainPixelData()
    {
        var data = new byte[2 * 2 * 3];
        Array.Fill(data, (byte)200);
        var frame = new WebcamFrame(data, 2, 2, 0, 1, DateTimeOffset.UtcNow);

        var text = frame.ToString();

        Assert.DoesNotContain("Data", text);
        Assert.True(text.Length < 120, "a description of a frame must be a short summary, not its pixels");
    }
}
