using Xunit;

namespace EndpointDlp.WebcamPrivacy.Detection.Tests;

public class FrameAndOptionsTests
{
    [Fact]
    public void Valid_frame_passes() => Assert.Null(Fx.Frame(640, 480).Validate());

    [Fact]
    public void Padded_stride_is_accepted() => Assert.Null(Fx.Frame(100, 50, padBytes: 8).Validate());

    [Fact]
    public void Exact_size_buffer_without_trailing_padding_is_accepted()
    {
        // last row needs only width*3 bytes, even when stride is larger
        var data = new byte[(50 - 1) * 308 + 300];
        Assert.Null(new DetectionFrame(data, 100, 50, 308, Fx.T0).Validate());
    }

    [Fact] public void Default_frame_is_invalid() => Assert.NotNull(default(DetectionFrame).Validate());

    [Fact] public void Zero_width_is_invalid() => Assert.NotNull(new DetectionFrame(new byte[10], 0, 10, 0, Fx.T0).Validate());

    [Fact] public void Negative_height_is_invalid() => Assert.NotNull(new DetectionFrame(new byte[100], 10, -1, 30, Fx.T0).Validate());

    [Fact] public void Stride_smaller_than_row_is_invalid() => Assert.NotNull(new DetectionFrame(new byte[3000], 100, 10, 299, Fx.T0).Validate());

    [Fact] public void Short_buffer_is_invalid() => Assert.NotNull(new DetectionFrame(new byte[100 * 50 * 3 - 1], 100, 50, 300, Fx.T0).Validate());

    [Fact] public void Absurd_dimensions_are_invalid() => Assert.NotNull(new DetectionFrame(new byte[10], 20000, 1, 60000, Fx.T0).Validate());

    [Fact] public void Default_options_are_valid() => Assert.Empty(new DetectionOptions { ModelPath = "m.onnx" }.Validate());

    [Fact] public void Model_path_required_only_when_asked() 
    {
        Assert.Single(new DetectionOptions().Validate());
        Assert.Empty(new DetectionOptions().Validate(requireModelPath: false));
    }

    [Theory]
    [InlineData(0.0)]
    [InlineData(-0.1)]
    [InlineData(1.5)]
    [InlineData(double.NaN)]
    public void Bad_confidence_is_rejected(double conf) =>
        Assert.Single(new DetectionOptions { ModelPath = "m", ConfidenceThreshold = conf }.Validate());

    [Theory]
    [InlineData(0.0)]
    [InlineData(1.0)]
    public void Bad_iou_is_rejected(double iou) =>
        Assert.Single(new DetectionOptions { ModelPath = "m", IouThreshold = iou }.Validate());

    [Fact]
    public void Bad_target_classes_are_rejected()
    {
        Assert.Single(new DetectionOptions { ModelPath = "m", TargetClasses = Array.Empty<string>() }.Validate());
        Assert.Single(new DetectionOptions { ModelPath = "m", TargetClasses = new[] { "laptop" } }.Validate());
    }

    [Fact]
    public void Bad_area_fractions_and_threads_are_rejected()
    {
        Assert.Single(new DetectionOptions { ModelPath = "m", MinBoxAreaFraction = 0.5, MaxBoxAreaFraction = 0.4 }.Validate());
        Assert.Single(new DetectionOptions { ModelPath = "m", IntraOpThreads = 0 }.Validate());
    }
}
