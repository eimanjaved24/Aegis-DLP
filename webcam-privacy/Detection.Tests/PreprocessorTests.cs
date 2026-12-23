using Xunit;

namespace EndpointDlp.WebcamPrivacy.Detection.Tests;

public class PreprocessorTests
{
    private static float[] Buf(int size) => new float[3 * size * size];

    [Fact]
    public void Four_by_three_frame_is_letterboxed_and_converted_to_rgb_planes()
    {
        var dest = Buf(640);
        var lb = YoloPreprocessor.Preprocess(Fx.Frame(640, 480, b: 10, g: 20, r: 30), 640, dest);
        Assert.Equal(1.0, lb.Ratio);
        Assert.Equal(0, lb.PadX);
        Assert.Equal(80, lb.PadY);
        int plane = 640 * 640, centre = 320 * 640 + 320;
        Assert.True(Fx.Near(dest[0 * plane + centre], 30 / 255.0, 1e-5), "R plane");
        Assert.True(Fx.Near(dest[1 * plane + centre], 20 / 255.0, 1e-5), "G plane");
        Assert.True(Fx.Near(dest[2 * plane + centre], 10 / 255.0, 1e-5), "B plane");
        Assert.True(Fx.Near(dest[0], 114 / 255.0, 1e-5), "padding is grey 114");
    }

    [Fact]
    public void Downscale_by_two_averages_neighbouring_pixels()
    {
        // 256x144 into 128: ratio 0.5 -> 128x72, padY 28. Blue = column index, so after a
        // 2x bilinear downscale dst x maps to src x = 2x + 0.5.
        int w = 256, h = 144;
        var data = new byte[w * h * 3];
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++) data[(y * w + x) * 3] = (byte)x;
        var dest = Buf(128);
        var lb = YoloPreprocessor.Preprocess(new DetectionFrame(data, w, h, w * 3, Fx.T0), 128, dest);
        Assert.Equal(0.5, lb.Ratio);
        Assert.Equal(28, lb.PadY);
        int plane = 128 * 128;
        foreach (int x in new[] { 0, 5, 64, 127 })
            Assert.True(Fx.Near(dest[2 * plane + (28 + 10) * 128 + x], (2 * x + 0.5) / 255.0, 1e-4), $"x={x}");
    }

    [Fact]
    public void Portrait_frame_is_padded_left_and_right()
    {
        var lb = YoloPreprocessor.Preprocess(Fx.Frame(480, 640), 640, Buf(640));
        Assert.Equal(80, lb.PadX);
        Assert.Equal(0, lb.PadY);
        Assert.Equal(480, lb.ScaledWidth);
    }

    [Fact]
    public void Row_padding_bytes_are_never_sampled()
    {
        // pixels are black, padding bytes are 255: any leak would show up as bright pixels
        var dest = Buf(64);
        YoloPreprocessor.Preprocess(Fx.Frame(64, 48, padBytes: 16), 64, dest);
        int plane = 64 * 64, firstRow = (64 - 48) / 2;
        for (int y = firstRow; y < firstRow + 48; y++)
            for (int x = 0; x < 64; x++)
                Assert.True(dest[y * 64 + x] == 0f && dest[plane + y * 64 + x] == 0f && dest[2 * plane + y * 64 + x] == 0f,
                    $"leak at {x},{y}");
    }


    [Fact]
    public void Matches_python_reference_on_a_patterned_frame()
    {
        // 37x23 frame with a deterministic pattern, letterboxed into 32 (non-integer scale, padding rows).
        // Expected values were produced by tools/webcam-detection/wcd/reference.py:preprocess on the same frame.
        int w = 37, h = 23;
        var data = new byte[w * h * 3];
        for (int y = 0; y < h; y++)
            for (int x = 0; x < w; x++)
            {
                int o = (y * w + x) * 3;
                data[o] = (byte)((x * 7 + y * 13) % 256);
                data[o + 1] = (byte)((x * 11 + y * 5 + 40) % 256);
                data[o + 2] = (byte)((x * 3 + y * 17 + 90) % 256);
            }
        var dest = Buf(32);
        var lb = YoloPreprocessor.Preprocess(new DetectionFrame(data, w, h, w * 3, Fx.T0), 32, dest);
        Assert.True(Fx.Near(lb.Ratio, 0.8648648648648649, 1e-9));
        Assert.Equal(0, lb.PadX);
        Assert.Equal(6, lb.PadY);
        var samples = new (int Plane, int Y, int X, float Value)[]
        {
            (0, 12, 0, 0.818860f), (0, 12, 31, 0.236630f), (1, 16, 10, 0.885968f), (2, 16, 31, 0.572267f),
            (0, 9, 5, 0.656875f), (1, 20, 17, 0.321385f), (2, 25, 3, 0.211189f), (0, 5, 20, 0.447059f),
            (1, 15, 15, 0.108885f), (2, 10, 28, 0.125282f), (0, 22, 12, 0.744841f), (1, 8, 31, 0.749081f),
        };
        foreach (var s in samples)
            Assert.True(Fx.Near(dest[s.Plane * 32 * 32 + s.Y * 32 + s.X], s.Value, 1e-4), $"plane {s.Plane} y {s.Y} x {s.X}");
    }

    [Fact]
    public void Wrong_destination_size_throws() =>
        Assert.Throws<ArgumentException>(() => YoloPreprocessor.Preprocess(Fx.Frame(10, 10), 64, new float[5]));
}
