using System.Globalization;
using System.IO;
using System.Text.Json;
using EndpointDlp.WebcamPrivacy.Capture;
using EndpointDlp.WebcamPrivacy.Detection;
using EndpointDlp.WebcamPrivacy.Enforcement;
using EndpointDlp.WebcamPrivacy.Enforcement.Windows;
using EndpointDlp.WebcamPrivacy.LiveDemo;

// Live webcam privacy demo. Frames stay in memory: nothing is saved, logged or sent.
//
//   --model <file.onnx>    default: Model\fine-tuned, else Model\pretrained
//   --camera <n>           camera number (default 0)
//   --threshold <0..1>     default 0.25 for the fine-tuned model, 0.30 for the pretrained one
//   --duration <seconds>   longest blackout (default 8)
//   --log-only             report detections, never cover the screen
//   --image <picture>      use a picture instead of the webcam
//   --seconds <n>          stop by itself after n seconds

// The fine-tuned model described in tools/webcam-detection/MODEL_CARD.md (round 3).
const string FineTunedSha256 = "5c8f4510243b7afd42f76313f3fffb91dfb1ab2d2f684e3b734fc5436724142c";

try
{
    return await RunAsync();
}
catch (Exception ex) when (ex is WebcamDetectionException or ArgumentException or FormatException or IOException or JsonException)
{
    Console.Error.WriteLine($"Cannot start: {ex.Message}");
    return 2;
}

async Task<int> RunAsync()
{
    var modelPath = Arg("--model") ?? FindModel();
    if (modelPath is null)
    {
        Console.Error.WriteLine("No model found. See README.md for the files to put in the Model folder.");
        return 2;
    }

    var fineTuned = ManifestStatus(modelPath) == "fine-tuned";
    var threshold = Number("--threshold") ?? (fineTuned ? 0.25 : 0.30);
    var logOnly = args.Contains("--log-only");

    using var engine = WebcamDetectionEngine.Create(new DetectionOptions
    {
        ModelPath = modelPath,
        PinnedSha256 = fineTuned ? FineTunedSha256 : null,
        ConfidenceThreshold = threshold,
    });

    var options = new PrivacyEnforcementOptions
    {
        BlackoutEnabled = !logOnly,
        MinimumConfidence = threshold,
        BlackoutDurationSeconds = (int)(Number("--duration") ?? 8),
        CooldownSeconds = 5,
    };
    if (options.Validate() is { Count: > 0 } errors) throw new ArgumentException(string.Join("; ", errors));

    await using var overlay = new WpfBlackoutOverlay();
    await using var controller = new PrivacyEnforcementController(options, overlay, new Win32DisplayProvider());
    controller.EnforcementRecorded += (_, r) => Log($"ACTION   {r.ToJson()}");

    var picture = Arg("--image");
    await using var capture = new WebcamCaptureService(
        new WebcamCaptureOptions
        {
            Enabled = true,
            PreferredCameraId = (int)(Number("--camera") ?? 0),
            CaptureFps = 4,
            FrameWidth = 1280,
            FrameHeight = 720,
            BufferSize = 1,
            ReconnectIntervalSeconds = 2,
        },
        picture is null ? null : new ImageWebcamProvider(picture));
    capture.StatusChanged += (_, s) => Log($"CAMERA   {s.State}{(s.LastError is null ? "" : $" ({s.LastError})")}");

    Console.WriteLine($"Aegis webcam privacy demo. Model: {engine.Model.Name} ({engine.Model.Status}), finds: {string.Join(", ", engine.ActiveClasses)}, threshold {threshold:0.00}");
    Console.WriteLine(logOnly ? "Log only: the screen is never covered." : $"Blackout: up to {options.BlackoutDurationSeconds} s. Restore any time with Esc or Ctrl+Shift+R.");
    Console.WriteLine("Press Ctrl+C to stop.\n");

    using var stop = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
    if (Number("--seconds") is { } seconds) stop.CancelAfter(TimeSpan.FromSeconds(seconds));

    var stabilizer = new DetectionStabilizer();
    var inView = false;
    long frames = 0;
    try
    {
        await capture.StartAsync(stop.Token);
        // Checked here too: when detection is slower than the camera a frame is always
        // waiting, and WaitForFrameAsync then returns without looking at the token.
        while (!stop.IsCancellationRequested && await capture.WaitForFrameAsync(stop.Token) is { } frame)
        {
            IReadOnlyList<ConfirmedDetection> confirmed;
            try
            {
                var df = new DetectionFrame(frame.Data, frame.Width, frame.Height, frame.Stride, frame.CapturedAtUtc);
                confirmed = stabilizer.Update(engine.Detect(df), df.TimestampUtc);
            }
            catch (DetectionInferenceException ex)
            {
                Log($"SKIPPED  {ex.Message}");
                continue;
            }
            frames++;

            if (confirmed.Count == 0)
            {
                if (inView)
                {
                    inView = false;
                    Log("CLEAR    nothing in view");
                    await controller.ClearDetectionAsync(stop.Token);
                }
                continue;
            }

            var best = confirmed.MaxBy(c => c.Detection.Confidence)!;
            if (!inView) Log($"DETECTED {best.ClassName} ({best.Detection.Confidence:P0})");
            inView = true;
            // Sent for every confirmed frame: the controller itself ignores repeats
            // while a blackout is active and during the cooldown.
            await controller.HandleDetectionAsync(new PrivacyDetectionEvent
            {
                EventId = Guid.NewGuid().ToString(),
                DetectionType = best.ClassName,
                Confidence = best.Detection.Confidence,
                DetectedAt = best.Detection.Timestamp,
                CameraId = $"camera-{frame.CameraId}",
                Reason = $"confirmed_{best.ClassName}_detection",
                Confirmed = true,
                ConsecutiveDetections = best.Hits,
            }, stop.Token);
        }
    }
    catch (OperationCanceledException) when (stop.IsCancellationRequested)
    {
    }

    Console.WriteLine($"\nStopped. {frames} frames checked, none saved.");
    return 0;
}

string? Arg(string name)
{
    var i = Array.IndexOf(args, name);
    if (i < 0) return null;
    return i + 1 < args.Length ? args[i + 1] : throw new ArgumentException($"{name} needs a value");
}

double? Number(string name) => Arg(name) is { } v ? double.Parse(v, CultureInfo.InvariantCulture) : null;

// Looks beside the program, then upwards as far as the project folder.
static string? FindModel()
{
    for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
    {
        foreach (var kind in new[] { "fine-tuned", "pretrained" })
        {
            var file = Path.Combine(dir.FullName, "Model", kind, $"webcam-detector-{kind}.onnx");
            if (File.Exists(file)) return file;
        }
        if (File.Exists(Path.Combine(dir.FullName, "EndpointDlp.WebcamPrivacy.LiveDemo.csproj"))) break;
    }
    return null;
}

static string? ManifestStatus(string modelPath)
{
    var manifest = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(modelPath))!, "model-manifest.json");
    if (!File.Exists(manifest)) return null; // the engine reports this properly
    using var doc = JsonDocument.Parse(File.ReadAllText(manifest));
    return doc.RootElement.TryGetProperty("status", out var s) ? s.GetString() : null;
}

static void Log(string text) => Console.WriteLine($"{DateTime.Now:HH:mm:ss} {text}");
