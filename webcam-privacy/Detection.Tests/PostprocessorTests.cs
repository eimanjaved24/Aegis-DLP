using Xunit;

namespace EndpointDlp.WebcamPrivacy.Detection.Tests;

public class PostprocessorTests
{
    // 1280x720 frame letterboxed into 640: ratio 0.5, pad (0, 140).
    private static readonly LetterboxInfo Lb = new(0.5, 0, 140, 640, 360);
    private static readonly Dictionary<int, string> Both = new() { [0] = "phone", [1] = "camera" };

    /// <summary>
    /// Same 12-anchor tensor that tools/webcam-detection/wcd/reference.py decodes; the expected
    /// values below were produced by running that Python reference (conf 0.25, iou 0.45).
    /// </summary>
    private static InferenceOutput ParityTensor()
    {
        var o = Fx.Output(2, 12,
            (200, 300, 100, 150, 0, 0.90f),  // phone
            (205, 305, 100, 150, 0, 0.70f),  // duplicate of the above -> suppressed by NMS
            (400, 200, 60, 60, 1, 0.60f),    // camera
            (410, 205, 60, 60, 1, 0.55f),    // duplicate camera -> suppressed
            (50, 50, 40, 40, 0, 0.20f),      // below threshold
            (560, 420, 80, 40, 1, 0.85f),    // camera
            (320, 300, 50, 50, 0, 0.40f),    // phone 0.40, camera 0.30 on the same anchor
            (10, 10, 30, 30, 0, 0.80f),      // lies outside the image after un-letterboxing -> dropped
            (500, 500, 40, 40, 1, 0.62f));   // camera 0.62, phone 0.45; runs off the bottom edge
        int n = 12;
        o.Data[(4 + 1) * n + 6] = 0.30f;
        o.Data[(4 + 0) * n + 8] = 0.45f;
        return o;
    }

    private static void Expect(List<Candidate> got, params (string Cls, double Conf, double X1, double Y1, double X2, double Y2)[] want)
    {
        Assert.Equal(want.Length, got.Count);
        for (int i = 0; i < want.Length; i++)
        {
            Assert.Equal(want[i].Cls, got[i].ClassName);
            Assert.True(Fx.Near(got[i].Confidence, want[i].Conf, 1e-4), $"conf[{i}] {got[i].Confidence}");
            Assert.True(Fx.Near(got[i].X1, want[i].X1), $"x1[{i}] {got[i].X1}");
            Assert.True(Fx.Near(got[i].Y1, want[i].Y1), $"y1[{i}] {got[i].Y1}");
            Assert.True(Fx.Near(got[i].X2, want[i].X2), $"x2[{i}] {got[i].X2}");
            Assert.True(Fx.Near(got[i].Y2, want[i].Y2), $"y2[{i}] {got[i].Y2}");
        }
    }

    [Fact]
    public void Matches_python_reference_for_both_classes() =>
        Expect(YoloPostprocessor.Decode(ParityTensor(), Both, 0.25, 0.45, Lb, 1280, 720, compete: false),
            ("phone", 0.90, 300, 170, 500, 470),
            ("camera", 0.85, 1040, 520, 1200, 600),
            ("camera", 0.62, 960, 680, 1040, 720),
            ("camera", 0.60, 740, 60, 860, 180),
            ("phone", 0.40, 590, 270, 690, 370));

    [Fact]
    public void Matches_python_reference_phone_only() =>
        Expect(YoloPostprocessor.Decode(ParityTensor(), new Dictionary<int, string> { [0] = "phone" }, 0.25, 0.45, Lb, 1280, 720, compete: false),
            ("phone", 0.90, 300, 170, 500, 470),
            ("phone", 0.45, 960, 680, 1040, 720),
            ("phone", 0.40, 590, 270, 690, 370));

    [Fact]
    public void Matches_python_reference_camera_only() =>
        Expect(YoloPostprocessor.Decode(ParityTensor(), new Dictionary<int, string> { [1] = "camera" }, 0.25, 0.45, Lb, 1280, 720, compete: false),
            ("camera", 0.85, 1040, 520, 1200, 600),
            ("camera", 0.62, 960, 680, 1040, 720),
            ("camera", 0.60, 740, 60, 860, 180),
            ("camera", 0.30, 590, 270, 690, 370));

    [Fact]
    public void Compete_mode_matches_python_reference_when_a_class_is_not_wanted()
    {
        // expected values from wcd/reference.py decode(..., class_ids={0}, compete=True) / ({1}) on the same tensor
        Expect(YoloPostprocessor.Decode(ParityTensor(), new Dictionary<int, string> { [0] = "phone" }, 0.25, 0.45, Lb, 1280, 720, compete: true),
            ("phone", 0.90, 300, 170, 500, 470),
            ("phone", 0.40, 590, 270, 690, 370));   // anchor 8 is dropped: the camera class (0.62) beats phone (0.45)
        Expect(YoloPostprocessor.Decode(ParityTensor(), new Dictionary<int, string> { [1] = "camera" }, 0.25, 0.45, Lb, 1280, 720, compete: true),
            ("camera", 0.85, 1040, 520, 1200, 600),
            ("camera", 0.62, 960, 680, 1040, 720),
            ("camera", 0.60, 740, 60, 860, 180));
    }

    [Fact]
    public void A_lookalike_class_wins_the_same_anchor_only_in_compete_mode()
    {
        // COCO-like 80 classes: anchor 0 scores "remote" (65) 0.60 and "cell phone" (67) 0.40
        var o = Fx.Output(80, 100, (320, 320, 100, 100, 65, 0.60f));
        o.Data[(4 + 67) * 100 + 0] = 0.40f;
        var phone = new Dictionary<int, string> { [67] = "phone" };
        var lb = new LetterboxInfo(1, 0, 0, 640, 640);
        Assert.Single(YoloPostprocessor.Decode(o, phone, 0.3, 0.45, lb, 640, 640, compete: false));
        Assert.Empty(YoloPostprocessor.Decode(o, phone, 0.3, 0.45, lb, 640, 640, compete: true));
        o.Data[(4 + 67) * 100 + 0] = 0.70f;   // now the phone wins
        Assert.Single(YoloPostprocessor.Decode(o, phone, 0.3, 0.45, lb, 640, 640, compete: true));
    }

    [Fact]
    public void Coco_style_model_maps_only_cell_phone_index()
    {
        // 80-class output where index 67 is "cell phone"; other classes are ignored entirely.
        var o = Fx.Output(80, 100, (320, 320, 100, 100, 67, 0.7f), (100, 100, 50, 50, 65, 0.9f));
        var got = YoloPostprocessor.Decode(o, new Dictionary<int, string> { [67] = "phone" }, 0.3, 0.45,
                                           new LetterboxInfo(1, 0, 0, 640, 640), 640, 640);
        Assert.Single(got);
        Assert.Equal("phone", got[0].ClassName);
    }

    [Fact]
    public void Everything_below_threshold_gives_empty_list() =>
        Assert.Empty(YoloPostprocessor.Decode(Fx.Output(2, 50, (100, 100, 40, 40, 0, 0.1f)), Both, 0.3, 0.45,
                                              new LetterboxInfo(1, 0, 0, 640, 640), 640, 640));

    [Fact]
    public void Nan_scores_and_boxes_are_ignored()
    {
        var o = Fx.Output(2, 50, (100, 100, 40, 40, 0, float.NaN), (200, 200, float.NaN, 40, 0, 0.9f));
        Assert.Empty(YoloPostprocessor.Decode(o, Both, 0.3, 0.45, new LetterboxInfo(1, 0, 0, 640, 640), 640, 640));
    }

    [Fact]
    public void Unexpected_output_shape_throws()
    {
        Assert.Throws<DetectionInferenceException>(() => YoloPostprocessor.Decode(
            new InferenceOutput(new float[600], new[] { 1, 100, 6 }), Both, 0.3, 0.45, Lb, 100, 100));
        Assert.Throws<DetectionInferenceException>(() => YoloPostprocessor.Decode(
            new InferenceOutput(new float[10], new[] { 1, 6, 100 }), Both, 0.3, 0.45, Lb, 100, 100)); // size != shape
    }

    [Fact]
    public void Class_index_beyond_model_classes_throws() =>
        Assert.Throws<DetectionInferenceException>(() => YoloPostprocessor.Decode(
            Fx.Output(2, 20), new Dictionary<int, string> { [67] = "phone" }, 0.3, 0.45, Lb, 100, 100));
}
