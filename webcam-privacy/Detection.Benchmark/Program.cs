using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using EndpointDlp.WebcamPrivacy.Detection;

// Measures the FULL Detect() call (letterbox + ONNX inference + decode + filtering) on this machine.
// Reports measured numbers only. Without --raw it feeds a synthetic frame: latency and memory are
// meaningful, detections are not (it contains no phone).
//
//   dotnet run -c Release --project webcam-privacy\Detection.Benchmark -- --model <path.onnx>
//       [--raw frame.bgr --width 640 --height 480] [--width 640 --height 480]
//       [--iterations 100] [--warmup 10] [--threads 2] [--conf 0.30] [--out bench-cs.json]
//       [--expect frame.json]   compare the detections with the Python reference (dump_frame_reference.py)

static string? Arg(string[] a, string name) { int i = Array.IndexOf(a, name); return i >= 0 && i + 1 < a.Length ? a[i + 1] : null; }
static int IntArg(string[] a, string name, int dflt) => int.TryParse(Arg(a, name), out var v) ? v : dflt;

if (args.Contains("--help") || Arg(args, "--model") is null)
{
    Console.WriteLine("usage: --model <path.onnx> [--raw frame.bgr] [--width W --height H] [--iterations N] [--warmup N] [--threads N] [--conf C] [--out file.json] [--expect reference.json]");
    return Arg(args, "--model") is null && !args.Contains("--help") ? 2 : 0;
}

int width = IntArg(args, "--width", 640), height = IntArg(args, "--height", 480);
int iterations = IntArg(args, "--iterations", 100), warmup = IntArg(args, "--warmup", 10), threads = IntArg(args, "--threads", 2);
double conf = double.TryParse(Arg(args, "--conf"), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var c) ? c : 0.30;

byte[] pixels;
string frameKind;
if (Arg(args, "--raw") is { } rawPath)
{
    pixels = File.ReadAllBytes(rawPath);
    if (pixels.Length != width * height * 3)
    {
        Console.Error.WriteLine($"--raw file is {pixels.Length} bytes but {width}x{height} BGR24 needs {width * height * 3}.");
        return 2;
    }
    frameKind = "real frame from --raw";
}
else
{
    var rng = new Random(0);
    pixels = new byte[width * height * 3];
    rng.NextBytes(pixels);
    frameKind = "SYNTHETIC random noise (latency/memory only; no meaningful detections)";
}

var proc = Process.GetCurrentProcess();
long rssBefore = proc.WorkingSet64;
var sw = Stopwatch.StartNew();
using var engine = WebcamDetectionEngine.Create(new DetectionOptions
{
    ModelPath = Arg(args, "--model")!,
    ConfidenceThreshold = conf,
    IntraOpThreads = threads,
});
double loadMs = sw.Elapsed.TotalMilliseconds;

var frame = new DetectionFrame(pixels, width, height, width * 3, DateTimeOffset.UtcNow);
var lat = new List<double>(iterations);
int totalDetections = 0, framesWithDetection = 0;
var confs = new List<double>();
IReadOnlyList<DetectionResult> lastResults = Array.Empty<DetectionResult>();
for (int i = 0; i < warmup + iterations; i++)
{
    var t0 = Stopwatch.GetTimestamp();
    var results = engine.Detect(frame);
    double ms = Stopwatch.GetElapsedTime(t0).TotalMilliseconds;
    lastResults = results;
    if (i < warmup) continue;
    lat.Add(ms);
    totalDetections += results.Count;
    if (results.Count > 0) framesWithDetection++;
    confs.AddRange(results.Select(r => r.Confidence));
}
proc.Refresh();
lat.Sort();
double Pct(double p) => lat[Math.Min(lat.Count - 1, (int)Math.Ceiling(p * lat.Count) - 1)];
double mean = lat.Average();

var report = new
{
    model = engine.Model.Name,
    status = engine.Model.Status,
    sha256 = engine.Model.Sha256,
    input_size = engine.Model.InputSize,
    active_classes = engine.ActiveClasses,
    frame = $"{width}x{height}",
    frame_source = frameKind,
    iterations,
    ort_threads = threads,
    conf_threshold = conf,
    model_load_ms = Math.Round(loadMs),
    detect_latency_ms = new { mean = Math.Round(mean, 1), p50 = Math.Round(Pct(0.50), 1), p95 = Math.Round(Pct(0.95), 1), max = Math.Round(lat[^1], 1) },
    throughput_fps = Math.Round(1000.0 / mean, 2),
    memory_mb = new
    {
        working_set_before_model = rssBefore / 1_000_000,
        peak_working_set = proc.PeakWorkingSet64 / 1_000_000,
        delta = (proc.PeakWorkingSet64 - rssBefore) / 1_000_000,
        gc_heap = GC.GetTotalMemory(false) / 1_000_000,
    },
    detections = new { total = totalDetections, frames_with_detection = framesWithDetection, mean_confidence = confs.Count > 0 ? Math.Round(confs.Average(), 3) : (double?)null },
    hardware = new
    {
        cpu = Environment.GetEnvironmentVariable("PROCESSOR_IDENTIFIER") ?? RuntimeInformation.ProcessArchitecture.ToString(),
        logical_cores = Environment.ProcessorCount,
        os = RuntimeInformation.OSDescription,
        runtime = RuntimeInformation.FrameworkDescription,
        build = Debugger.IsAttached ? "debugger attached" : (IsOptimized() ? "Release" : "Debug (numbers are pessimistic; use -c Release)"),
    },
};
var json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
Console.WriteLine(json);
if (Arg(args, "--out") is { } outPath) File.WriteAllText(outPath, json);

if (Arg(args, "--expect") is { } expectPath)
{
    // Parity check against tools/webcam-detection/dump_frame_reference.py output for the SAME raw frame.
    using var doc = JsonDocument.Parse(File.ReadAllText(expectPath));
    var expected = doc.RootElement.GetProperty("detections").EnumerateArray().Select(d =>
    {
        var b = d.GetProperty("box").EnumerateArray().Select(v => v.GetDouble()).ToArray();
        return (Cls: d.GetProperty("class_name").GetString()!, Conf: d.GetProperty("confidence").GetDouble(), X1: b[0], Y1: b[1], X2: b[2], Y2: b[3]);
    }).ToList();

    static double Iou((double X1, double Y1, double X2, double Y2) a, (double X1, double Y1, double X2, double Y2) b)
    {
        double iw = Math.Max(0, Math.Min(a.X2, b.X2) - Math.Max(a.X1, b.X1)), ih = Math.Max(0, Math.Min(a.Y2, b.Y2) - Math.Max(a.Y1, b.Y1));
        double inter = iw * ih, u = (a.X2 - a.X1) * (a.Y2 - a.Y1) + (b.X2 - b.X1) * (b.Y2 - b.Y1) - inter;
        return u <= 0 ? 0 : inter / u;
    }

    var unmatchedActual = lastResults.ToList();
    int missing = 0;
    foreach (var e in expected)
    {
        var match = unmatchedActual.FirstOrDefault(a => a.ClassName == e.Cls
            && Iou((e.X1, e.Y1, e.X2, e.Y2), (a.BoundingBox.X, a.BoundingBox.Y, a.BoundingBox.Right, a.BoundingBox.Bottom)) >= 0.85
            && Math.Abs(a.Confidence - e.Conf) <= 0.03);
        if (match is null) { missing++; Console.WriteLine($"PARITY MISSING  expected {e.Cls} {e.Conf:F3} [{e.X1:F0},{e.Y1:F0},{e.X2:F0},{e.Y2:F0}]"); }
        else unmatchedActual.Remove(match);
    }
    foreach (var a in unmatchedActual)
        Console.WriteLine($"PARITY EXTRA    C# returned {a.ClassName} {a.Confidence:F3} [{a.BoundingBox.X:F0},{a.BoundingBox.Y:F0},{a.BoundingBox.Right:F0},{a.BoundingBox.Bottom:F0}] not in the reference");
    bool ok = missing == 0 && unmatchedActual.Count == 0;
    Console.WriteLine($"PARITY {(ok ? "PASS" : "FAIL")}: reference {expected.Count} detection(s), C# {lastResults.Count}");
    return ok ? 0 : 1;
}
return 0;

static bool IsOptimized() =>
    typeof(Program).Assembly.GetCustomAttributes(typeof(DebuggableAttribute), false)
        .Cast<DebuggableAttribute>().All(d => !d.IsJITOptimizerDisabled);
