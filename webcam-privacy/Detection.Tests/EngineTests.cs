using Xunit;

namespace EndpointDlp.WebcamPrivacy.Detection.Tests;

public class EngineTests
{
    // 1280x720 frame -> letterbox ratio 0.5, pad (0, 140) in a 640 model input.
    private static DetectionFrame Frame720(DateTimeOffset? ts = null) => Fx.Frame(1280, 720, ts: ts);

    private static WebcamDetectionEngine Engine(InferenceOutput output, DetectionOptions? o = null, ModelInfo? m = null,
                                                FakeBackend? backend = null) =>
        new(backend ?? new FakeBackend(640, output), m ?? Fx.Model(), o ?? new DetectionOptions());

    [Fact]
    public void Detects_a_phone_with_box_timestamp_and_model_name()
    {
        var ts = Fx.T0.AddSeconds(5);
        using var e = Engine(Fx.Output(2, 100, (320, 320, 100, 150, 0, 0.9f)));
        var r = Assert.Single(e.Detect(Frame720(ts)));
        Assert.Equal("phone", r.ClassName);
        Assert.True(Fx.Near(r.Confidence, 0.9, 1e-4));
        Assert.Equal(ts, r.Timestamp);
        Assert.Equal("test-model", r.ModelName);
        Assert.True(Fx.Near(r.BoundingBox.X, 540) && Fx.Near(r.BoundingBox.Y, 210));
        Assert.True(Fx.Near(r.BoundingBox.Width, 200) && Fx.Near(r.BoundingBox.Height, 300));
    }

    [Fact]
    public void Detects_a_camera()
    {
        using var e = Engine(Fx.Output(2, 100, (320, 320, 100, 100, 1, 0.8f)));
        Assert.Equal("camera", Assert.Single(e.Detect(Frame720())).ClassName);
    }

    [Fact]
    public void No_object_gives_empty_result()
    {
        using var e = Engine(Fx.Output(2, 100));
        Assert.Empty(e.Detect(Frame720()));
    }

    [Fact]
    public void Multiple_objects_are_returned_highest_confidence_first()
    {
        using var e = Engine(Fx.Output(2, 100, (150, 250, 80, 80, 0, 0.6f), (500, 300, 90, 90, 1, 0.9f)));
        var r = e.Detect(Frame720());
        Assert.Equal(2, r.Count);
        Assert.Equal("camera", r[0].ClassName);
        Assert.Equal("phone", r[1].ClassName);
    }

    [Fact]
    public void Confidence_threshold_is_applied()
    {
        var o = Fx.Output(2, 100, (320, 320, 100, 100, 0, 0.45f));
        using (var strict = Engine(o, new DetectionOptions { ConfidenceThreshold = 0.5 })) Assert.Empty(strict.Detect(Frame720()));
        using (var lax = Engine(o, new DetectionOptions { ConfidenceThreshold = 0.4 })) Assert.Single(lax.Detect(Frame720()));
    }

    [Fact]
    public void Class_filter_limits_reported_classes()
    {
        var o = Fx.Output(2, 100, (150, 250, 80, 80, 0, 0.6f), (500, 300, 90, 90, 1, 0.9f));
        using var e = Engine(o, new DetectionOptions { TargetClasses = new[] { "phone" } });
        Assert.Equal("phone", Assert.Single(e.Detect(Frame720())).ClassName);
        Assert.Equal(new[] { "phone" }, e.ActiveClasses.ToArray());
    }

    [Fact]
    public void Lookalike_class_suppresses_a_phone_by_default_and_not_when_competition_is_off()
    {
        // 80-class output: "remote" (65) 0.60 beats "cell phone" (67) 0.40 on the same anchor
        var o = Fx.Output(80, 100, (320, 320, 100, 150, 65, 0.60f));
        o.Data[(4 + 67) * 100 + 0] = 0.40f;
        var model = Fx.Model(640, (67, "phone"));
        using (var competing = new WebcamDetectionEngine(new FakeBackend(640, o), model, new DetectionOptions()))
            Assert.Empty(competing.Detect(Frame720()));
        using (var phoneOnly = new WebcamDetectionEngine(new FakeBackend(640, o), model, new DetectionOptions { CompeteWithOtherClasses = false }))
            Assert.Equal("phone", Assert.Single(phoneOnly.Detect(Frame720())).ClassName);
    }

    [Fact]
    public void Requesting_a_class_the_model_lacks_fails_at_startup()
    {
        var phoneOnly = Fx.Model(640, (67, "phone"));
        Assert.Throws<ModelInitializationException>(() =>
            new WebcamDetectionEngine(new FakeBackend(640, Fx.Output(80, 10)), phoneOnly,
                                      new DetectionOptions { TargetClasses = new[] { "camera" } }));
    }

    [Fact]
    public void Pretrained_phone_only_model_works_with_default_targets()
    {
        using var e = new WebcamDetectionEngine(new FakeBackend(640, Fx.Output(80, 100, (320, 320, 100, 100, 67, 0.7f))),
                                                Fx.Model(640, (67, "phone")), new DetectionOptions());
        Assert.Equal("phone", Assert.Single(e.Detect(Frame720())).ClassName);
    }

    [Fact]
    public void Invalid_frames_are_rejected_without_running_the_model()
    {
        var backend = new FakeBackend(640, Fx.Output(2, 100));
        using var e = Engine(default, backend: backend);
        Assert.Throws<InvalidFrameException>(() => e.Detect(default));
        Assert.Throws<InvalidFrameException>(() => e.Detect(new DetectionFrame(new byte[10], 100, 100, 300, Fx.T0)));
        Assert.Equal(0, backend.Calls);
    }

    [Fact]
    public void Inference_failure_is_wrapped()
    {
        using var e = Engine(default, backend: new FakeBackend(640, _ => throw new InvalidOperationException("boom")));
        var ex = Assert.Throws<DetectionInferenceException>(() => e.Detect(Frame720()));
        Assert.NotNull(ex.InnerException);
    }

    [Fact]
    public void Unusable_model_output_is_an_inference_error()
    {
        using var e = Engine(new InferenceOutput(new float[10], new[] { 3, 3 }));
        Assert.Throws<DetectionInferenceException>(() => e.Detect(Frame720()));
    }

    [Fact]
    public void Backend_and_model_input_size_must_agree() =>
        Assert.Throws<ModelInitializationException>(() =>
            new WebcamDetectionEngine(new FakeBackend(320, Fx.Output(2, 10)), Fx.Model(640), new DetectionOptions()));

    [Fact]
    public void Bounding_boxes_are_inside_the_frame_with_positive_size()
    {
        // one box hanging off the right edge, one off the bottom
        using var e = Engine(Fx.Output(2, 100, (630, 300, 100, 100, 0, 0.9f), (200, 495, 100, 60, 1, 0.8f)));
        var r = e.Detect(Frame720());
        Assert.Equal(2, r.Count);
        foreach (var d in r)
        {
            Assert.True(d.BoundingBox.X >= 0 && d.BoundingBox.Y >= 0);
            Assert.True(d.BoundingBox.Width > 0 && d.BoundingBox.Height > 0);
            Assert.True(d.BoundingBox.Right <= 1280 + 1e-6 && d.BoundingBox.Bottom <= 720 + 1e-6);
        }
    }

    [Fact]
    public void Implausibly_small_and_large_boxes_are_dropped_as_noise()
    {
        // 10x10 model px = 20x20 frame px = 0.043% of the frame (< 0.05%); the big one covers the frame
        using var e = Engine(Fx.Output(2, 100, (200, 200, 10, 10, 0, 0.9f), (320, 320, 640, 360, 1, 0.9f)));
        Assert.Empty(e.Detect(Frame720()));
    }

    [Fact]
    public void Frame_buffer_is_never_modified()
    {
        var frame = Fx.Frame(320, 240, b: 7, g: 8, r: 9);
        var before = frame.Bgr24.ToArray();
        using var e = Engine(Fx.Output(2, 100));
        e.Detect(frame);
        Assert.True(before.AsSpan().SequenceEqual(frame.Bgr24.Span));
    }

    [Fact]
    public void Disposed_engine_refuses_work_and_releases_the_backend()
    {
        var backend = new FakeBackend(640, Fx.Output(2, 10));
        var e = Engine(default, backend: backend);
        e.Dispose();
        e.Dispose(); // idempotent
        Assert.True(backend.Disposed);
        Assert.Throws<ObjectDisposedException>(() => e.Detect(Frame720()));
    }

    [Fact]
    public void Create_with_missing_model_reports_model_unavailable() =>
        Assert.Throws<ModelUnavailableException>(() =>
            WebcamDetectionEngine.Create(new DetectionOptions { ModelPath = Path.Combine(Path.GetTempPath(), "nope-" + Guid.NewGuid() + ".onnx") }));

    [Fact]
    public void Create_with_invalid_options_throws_before_touching_files() =>
        Assert.Throws<ArgumentException>(() => WebcamDetectionEngine.Create(new DetectionOptions { ModelPath = "m.onnx", ConfidenceThreshold = 5 }));

    [Fact]
    public void Create_with_tampered_model_fails_initialization() => Fx.WithTempDir(dir =>
    {
        var model = Path.Combine(dir, "m.onnx");
        File.WriteAllBytes(model, new byte[] { 1, 2, 3 });
        File.WriteAllText(Path.Combine(dir, "model-manifest.json"), ModelLoaderTests.Manifest(new string('0', 64)));
        Assert.Throws<ModelInitializationException>(() => WebcamDetectionEngine.Create(new DetectionOptions { ModelPath = model }));
    });

    /// <summary>
    /// Optional end-to-end check of the real ONNX Runtime path. Set WEBCAM_DETECTION_MODEL to an exported
    /// .onnx (with model-manifest.json next to it) to run it; without it the test is a no-op.
    /// </summary>
    [Fact]
    public void Real_model_smoke_test_when_available()
    {
        var path = Environment.GetEnvironmentVariable("WEBCAM_DETECTION_MODEL");
        if (string.IsNullOrEmpty(path)) return;
        using var e = WebcamDetectionEngine.Create(new DetectionOptions { ModelPath = path });
        var r = e.Detect(Fx.Frame(640, 480, b: 128, g: 128, r: 128));
        Assert.NotNull(r);
        Assert.True(r.All(d => d.ModelName == e.Model.Name && d.Confidence >= 0.3));
    }
}
