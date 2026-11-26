namespace EndpointDlp.WebcamPrivacy.Detection.Tests;

internal sealed class FakeBackend : IInferenceBackend
{
    private readonly Func<float[], InferenceOutput> _run;
    public int InputSize { get; }
    public int Calls { get; private set; }
    public bool Disposed { get; private set; }

    public FakeBackend(int size, InferenceOutput output) : this(size, _ => output) { }
    public FakeBackend(int size, Func<float[], InferenceOutput> run) { InputSize = size; _run = run; }

    public InferenceOutput Run(float[] input)
    {
        Calls++;
        return _run(input);
    }

    public void Dispose() => Disposed = true;
}

internal static class Fx
{
    public static readonly DateTimeOffset T0 = new(2026, 11, 25, 12, 0, 0, TimeSpan.Zero);

    /// <summary>Solid-colour BGR24 frame (optionally with row padding filled with 255).</summary>
    public static DetectionFrame Frame(int w, int h, byte b = 0, byte g = 0, byte r = 0,
                                       int padBytes = 0, DateTimeOffset? ts = null)
    {
        int stride = w * 3 + padBytes;
        var data = new byte[stride * h];
        for (int y = 0; y < h; y++)
        {
            for (int x = 0; x < w; x++)
            {
                int o = y * stride + x * 3;
                data[o] = b; data[o + 1] = g; data[o + 2] = r;
            }
            for (int p = w * 3; p < stride; p++) data[y * stride + p] = 255;
        }
        return new DetectionFrame(data, w, h, stride, ts ?? T0);
    }

    public static ModelInfo Model(int size = 640, params (int Idx, string Name)[] map)
    {
        var cm = map.Length == 0
            ? new Dictionary<int, string> { [0] = "phone", [1] = "camera" }
            : map.ToDictionary(m => m.Idx, m => m.Name);
        return new ModelInfo("test-model", "fine-tuned", size, cm, new string('a', 64));
    }

    /// <summary>YOLOv8-style output [1, 4+numClasses, n]; detections are in letterboxed model space.</summary>
    public static InferenceOutput Output(int numClasses, int n,
        params (float Cx, float Cy, float W, float H, int Cls, float Score)[] dets)
    {
        var data = new float[(4 + numClasses) * n];
        for (int i = 0; i < dets.Length; i++)
        {
            var d = dets[i];
            data[i] = d.Cx; data[n + i] = d.Cy; data[2 * n + i] = d.W; data[3 * n + i] = d.H;
            data[(4 + d.Cls) * n + i] = d.Score;
        }
        return new InferenceOutput(data, new[] { 1, 4 + numClasses, n });
    }

    public static DetectionResult Det(string cls, double conf, DateTimeOffset ts) =>
        new(cls, conf, new BoundingBox(10, 10, 100, 100), ts, "test-model");

    public static bool Near(double a, double b, double tol = 1e-3) => Math.Abs(a - b) <= tol;

    public static void WithTempDir(Action<string> body)
    {
        var dir = Path.Combine(Path.GetTempPath(), "wcd-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try { body(dir); }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }
}
