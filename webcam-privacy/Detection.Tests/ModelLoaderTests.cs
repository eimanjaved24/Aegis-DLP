using System.Security.Cryptography;
using Xunit;

namespace EndpointDlp.WebcamPrivacy.Detection.Tests;

public class ModelLoaderTests
{
    internal static string Manifest(string sha, string status = "fine-tuned", string classMap = "{\"0\":\"phone\",\"1\":\"camera\"}", int imgsz = 640) =>
        $"{{\"file\":\"m.onnx\",\"sha256\":\"{sha}\",\"status\":\"{status}\",\"imgsz\":{imgsz},\"output_class_map\":{classMap}}}";

    private static string Sha(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();

    private static string Setup(string dir, byte[] model, Func<string, string>? manifest = null)
    {
        var path = Path.Combine(dir, "webcam-detector-test.onnx");
        File.WriteAllBytes(path, model);
        File.WriteAllText(Path.Combine(dir, "model-manifest.json"), (manifest ?? (s => Manifest(s)))(Sha(model)));
        return path;
    }

    [Fact]
    public void Valid_model_loads_and_exposes_manifest_info() => Fx.WithTempDir(dir =>
    {
        var bytes = new byte[] { 1, 2, 3, 4, 5 };
        var loaded = ModelLoader.Load(new DetectionOptions { ModelPath = Setup(dir, bytes) });
        Assert.Equal("webcam-detector-test", loaded.Info.Name);
        Assert.Equal("fine-tuned", loaded.Info.Status);
        Assert.Equal(640, loaded.Info.InputSize);
        Assert.Equal("camera", loaded.Info.ClassMap[1]);
        Assert.Equal(Sha(bytes), loaded.Info.Sha256);
        Assert.True(bytes.AsSpan().SequenceEqual(loaded.ModelBytes));
    });

    [Fact]
    public void Pretrained_manifest_maps_coco_cell_phone() => Fx.WithTempDir(dir =>
    {
        var path = Setup(dir, new byte[] { 9 }, s => Manifest(s, "pretrained", "{\"67\":\"phone\"}"));
        var info = ModelLoader.Load(new DetectionOptions { ModelPath = path }).Info;
        Assert.Equal("pretrained", info.Status);
        Assert.Equal("phone", info.ClassMap[67]);
        Assert.Single(info.ClassMap);
    });

    [Fact]
    public void Missing_model_file_is_unavailable() => Fx.WithTempDir(dir =>
        Assert.Throws<ModelUnavailableException>(() => ModelLoader.Load(new DetectionOptions { ModelPath = Path.Combine(dir, "x.onnx") })));

    [Fact]
    public void Missing_manifest_is_unavailable() => Fx.WithTempDir(dir =>
    {
        var model = Path.Combine(dir, "m.onnx");
        File.WriteAllBytes(model, new byte[] { 1 });
        Assert.Throws<ModelUnavailableException>(() => ModelLoader.Load(new DetectionOptions { ModelPath = model }));
    });

    [Fact]
    public void Modified_model_fails_the_hash_check() => Fx.WithTempDir(dir =>
    {
        var path = Setup(dir, new byte[] { 1, 2, 3 });
        File.WriteAllBytes(path, new byte[] { 1, 2, 4 });
        var ex = Assert.Throws<ModelInitializationException>(() => ModelLoader.Load(new DetectionOptions { ModelPath = path }));
        Assert.Contains("hash", ex.Message);
    });

    [Fact]
    public void Pinned_hash_must_match() => Fx.WithTempDir(dir =>
    {
        var bytes = new byte[] { 5, 6, 7 };
        var path = Setup(dir, bytes);
        Assert.Throws<ModelInitializationException>(() =>
            ModelLoader.Load(new DetectionOptions { ModelPath = path, PinnedSha256 = new string('f', 64) }));
        var ok = ModelLoader.Load(new DetectionOptions { ModelPath = path, PinnedSha256 = Sha(bytes).ToUpperInvariant() });
        Assert.Equal(Sha(bytes), ok.Info.Sha256);
    });

    [Fact]
    public void Explicit_manifest_path_is_honoured() => Fx.WithTempDir(dir =>
    {
        var bytes = new byte[] { 1, 1, 1 };
        var model = Path.Combine(dir, "a.onnx");
        File.WriteAllBytes(model, bytes);
        var manifest = Path.Combine(dir, "elsewhere.json");
        File.WriteAllText(manifest, Manifest(Sha(bytes)));
        Assert.Equal(640, ModelLoader.Load(new DetectionOptions { ModelPath = model, ManifestPath = manifest }).Info.InputSize);
    });

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("{\"sha256\":\"abc\",\"status\":\"fine-tuned\",\"imgsz\":640,\"output_class_map\":{\"0\":\"phone\"}}")]
    public void Malformed_manifests_are_rejected(string json) =>
        Assert.Throws<ModelInitializationException>(() => ModelLoader.ParseManifest(json));

    [Fact]
    public void Manifest_with_unknown_class_status_size_or_empty_map_is_rejected()
    {
        var sha = new string('a', 64);
        Assert.Throws<ModelInitializationException>(() => ModelLoader.ParseManifest(Manifest(sha, classMap: "{\"0\":\"laptop\"}")));
        Assert.Throws<ModelInitializationException>(() => ModelLoader.ParseManifest(Manifest(sha, status: "magic")));
        Assert.Throws<ModelInitializationException>(() => ModelLoader.ParseManifest(Manifest(sha, imgsz: 8)));
        Assert.Throws<ModelInitializationException>(() => ModelLoader.ParseManifest(Manifest(sha, classMap: "{}")));
        Assert.Throws<ModelInitializationException>(() => ModelLoader.ParseManifest(Manifest(sha, classMap: "{\"x\":\"phone\"}")));
    }

    [Fact]
    public void Manifest_written_by_export_script_shape_parses()
    {
        // fields exactly as tools/webcam-detection/export_onnx.py writes them (plus extras that are ignored)
        var json = "{\"file\":\"webcam-detector-pretrained.onnx\",\"sha256\":\"99c01337672d2ad08ede54083ac55d510d7079506b7e59b856b98d7495478b96\"," +
                   "\"size_bytes\":12851144,\"status\":\"pretrained\",\"source_weights\":\"yolov8n.pt\",\"imgsz\":640,\"opset\":12," +
                   "\"input\":{\"name\":\"images\",\"shape\":[1,3,640,640]},\"output\":{\"name\":\"output0\",\"shape\":[1,84,8400]}," +
                   "\"output_class_map\":{\"67\":\"phone\"},\"license_note\":\"AGPL-3.0\"}";
        var m = ModelLoader.ParseManifest(json);
        Assert.Equal("pretrained", m.Status);
        Assert.Equal(640, m.ImgSz);
        Assert.Equal("phone", m.ClassMap[67]);
    }
}
