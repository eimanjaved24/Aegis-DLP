using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using EndpointDlp.WebcamPrivacy.Capture;
using EndpointDlp.WebcamPrivacy.Detection;

namespace EndpointDlp.Agent.Services;

// The detection models this build accepts. A file is loaded only when its
// SHA-256 is the one compiled in here, so a swapped model is refused.
// Camera detection exists only in the fine-tuned model.
public sealed record ApprovedWebcamModel(string Folder, string File, string Sha256, double DefaultThreshold);

public static class WebcamModelCatalog
{
    // The first one present is used. Thresholds: tools/webcam-detection/
    // MODEL_CARD.md (fine-tuned) and DetectionOptions' default (pretrained).
    public static readonly IReadOnlyList<ApprovedWebcamModel> Approved = new ApprovedWebcamModel[]
    {
        new("fine-tuned", "webcam-detector-fine-tuned.onnx", "5c8f4510243b7afd42f76313f3fffb91dfb1ab2d2f684e3b734fc5436724142c", 0.25),
        new("pretrained", "webcam-detector-pretrained.onnx", "6ac2849833dc00fe8f30f5594d6256025cecdbdcc2af5d5967289847365514b2", 0.30),
    };

    public static string DefaultDirectory => Path.Combine(AppContext.BaseDirectory, "WebcamModel");

    // The threshold the worker uses: the policy's, else in blackout mode the
    // more sensitive blackout default, else the model's own (null).
    public static double? ThresholdFor(HelperWebcamPolicy p) =>
        p.ConfidenceThreshold ?? (p.Blackout ? WebcamBlackoutTuning.DefaultThreshold : null);

    public static WebcamDetectionEngine Load(string directory, double? threshold, int threads = 1)
    {
        var model = Approved.FirstOrDefault(m => File.Exists(Path.Combine(directory, m.Folder, m.File)))
            ?? throw new ModelUnavailableException("No webcam detection model is installed.");
        return WebcamDetectionEngine.Create(new DetectionOptions
        {
            ModelPath = Path.Combine(directory, model.Folder, model.File),
            PinnedSha256 = model.Sha256,
            ConfidenceThreshold = threshold ?? model.DefaultThreshold,
            // Log only looks at one frame a second: one thread is plenty.
            // Blackout analyses every frame and must be fast (WebcamBlackoutTuning).
            IntraOpThreads = threads,
        });
    }
}

// The process that holds the camera: this executable, started by the session
// helper with Argument. Settings arrive as one JSON line on stdin, and stdin
// closing means stop. Reports go to stdout as ReportPrefix + JSON lines. It
// opens no pipe and no network connection and writes no file. Frames exist
// only in this process's memory and are dropped once the detector has read them.
public static class WebcamWorkerHost
{
    public const string Argument = "--internal-webcam-worker";
    public const string ReportPrefix = "aegis-webcam ";
    public const string AliveLine = ReportPrefix + "alive";

    public static readonly TimeSpan AliveInterval = TimeSpan.FromSeconds(10);
    public const int ReconnectSeconds = 30;
    public const int MaxConsecutiveInferenceFailures = 5;

    public const int ExitStopped = 0;
    public const int ExitFailed = 3;

    public static bool IsInvocation(string[] args) => args.Length == 1 && string.Equals(args[0], Argument, StringComparison.Ordinal);

    public static int Run()
    {
        using (var self = Process.GetCurrentProcess())
        {
            if (self.SessionId == 0) return SessionHelperExitCodes.WrongSession; // never from Session 0
        }
        // A native crash must end this process quietly, not show the user a dialog.
        _ = SetErrorMode(0x0001 | 0x0002);
        using var stdin = new StreamReader(Console.OpenStandardInput());
        using var stdout = new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true };
        return RunAsync(stdin, stdout, p => WebcamModelCatalog.Load(WebcamModelCatalog.DefaultDirectory, WebcamModelCatalog.ThresholdFor(p),
                p.Blackout ? WebcamBlackoutTuning.InferenceThreads : 1),
            provider: null, onStopOverdue: () => Environment.Exit(ExitFailed)).GetAwaiter().GetResult();
    }

    [DllImport("kernel32.dll")]
    private static extern uint SetErrorMode(uint mode);

    internal static string Format(WebcamReport report) => ReportPrefix + JsonSerializer.Serialize(report, SessionHelperProtocol.JsonOptions);

    // Null for anything that is not a valid report (native libraries may
    // print to stdout too).
    internal static WebcamReport? Parse(string line)
    {
        if (!line.StartsWith(ReportPrefix, StringComparison.Ordinal) || line.Length > 4096) return null;
        try
        {
            var report = JsonSerializer.Deserialize<WebcamReport>(line.AsSpan(ReportPrefix.Length), SessionHelperProtocol.JsonOptions);
            return report is not null && report.Validate() is null ? report : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    // loadModel and provider are replaced in tests (no model, no camera).
    internal static async Task<int> RunAsync(
        TextReader input, TextWriter output, Func<HelperWebcamPolicy, WebcamDetectionEngine> loadModel,
        IWebcamProvider? provider, Action? onStopOverdue = null)
    {
        HelperWebcamPolicy? policy;
        try
        {
            policy = JsonSerializer.Deserialize<HelperWebcamPolicy>(await input.ReadLineAsync() ?? "", SessionHelperProtocol.JsonOptions);
        }
        catch (JsonException)
        {
            return ExitFailed;
        }
        if (policy is null || policy.Validate() is not null) return ExitFailed;

        // Not disposed: the stdin reader below may still cancel it late.
        var stop = new CancellationTokenSource();
        var gate = new object();
        void Write(string line)
        {
            try
            {
                lock (gate) output.WriteLine(line);
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                stop.Cancel(); // the helper is gone
            }
        }

        _ = Task.Run(async () =>
        {
            try
            {
                while (await input.ReadLineAsync() is not null) { }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
            }
            stop.Cancel();
            if (onStopOverdue is null) return;
            await Task.Delay(TimeSpan.FromSeconds(5));
            onStopOverdue(); // a driver call that never returns must not keep the camera
        });

        // The model first: without one the camera is never opened.
        WebcamDetectionEngine engine;
        try
        {
            engine = loadModel(policy);
        }
        catch (Exception ex)
        {
            Write(Format(new WebcamReport(WebcamReport.Error, CameraId: policy.CameraId,
                Reason: ex is ModelUnavailableException ? WebcamReasons.ModelUnavailable : WebcamReasons.ModelRejected)));
            return ExitFailed;
        }

        using (engine)
        {
            var modelName = engine.Model.Name;
            var modelVersion = $"{engine.Model.Status}-{engine.Model.Sha256[..12].ToLowerInvariant()}";
            WebcamReport Report(string kind, string? reason = null) =>
                new(kind, Reason: reason, CameraId: policy.CameraId, ModelName: modelName, ModelVersion: modelVersion);

            await using var capture = new WebcamCaptureService(new WebcamCaptureOptions
            {
                Enabled = true,
                PreferredCameraId = policy.CameraId,
                CaptureFps = policy.Blackout ? WebcamBlackoutTuning.CaptureFps : policy.CaptureFps,
                BufferSize = 1,
                ReconnectIntervalSeconds = ReconnectSeconds,
            }, provider);

            var interval = TimeSpan.FromSeconds(policy.DetectionIntervalSeconds);
            var stabilizer = new DetectionStabilizer(policy.Blackout
                ? WebcamBlackoutTuning.Stabilizer()
                : new StabilizerOptions { MaxObservationAge = interval * 3 + TimeSpan.FromSeconds(1) });
            var opened = false;
            var faulted = false;
            string? reported = null;
            capture.StatusChanged += (_, s) =>
            {
                var report = s.State switch
                {
                    WebcamCaptureState.Running => Report(WebcamReport.Started) with { SupportedClasses = engine.ActiveClasses.Distinct().Order(StringComparer.Ordinal).ToList() },
                    WebcamCaptureState.Reconnecting => Report(WebcamReport.Unavailable,
                        s.LastError == "camera disconnected" ? WebcamReasons.CameraDisconnected : WebcamReasons.CameraNotOpened),
                    WebcamCaptureState.Faulted => Report(WebcamReport.Error, WebcamReasons.CaptureFailed),
                    _ => null,
                };
                if (report is null) return;
                // Only transitions: a camera that stays away is one report.
                // Its failed retries must not count as a new state either.
                var key = report.Kind;
                if (Interlocked.Exchange(ref reported, key) != key) Write(Format(report));
                if (report.Kind == WebcamReport.Started) Volatile.Write(ref opened, true);
                if (report.Kind == WebcamReport.Error) Volatile.Write(ref faulted, true);
            };

            using var alive = new Timer(_ => Write(AliveLine), null, TimeSpan.Zero, AliveInterval);
            var failures = 0;
            try
            {
                await capture.StartAsync(stop.Token);
                while (!stop.IsCancellationRequested && !Volatile.Read(ref faulted))
                {
                    WebcamFrame? frame;
                    using (var wait = CancellationTokenSource.CreateLinkedTokenSource(stop.Token))
                    {
                        wait.CancelAfter(TimeSpan.FromSeconds(1)); // then look at `faulted` again
                        try
                        {
                            frame = await capture.WaitForFrameAsync(wait.Token);
                        }
                        catch (OperationCanceledException) when (!stop.IsCancellationRequested)
                        {
                            continue;
                        }
                    }
                    if (frame is null) break;

                    if (Volatile.Read(ref opened))
                    {
                        Volatile.Write(ref opened, false);
                        stabilizer.Reset(); // nothing carries over from before a reconnect
                    }
                    try
                    {
                        var found = engine.Detect(new DetectionFrame(frame.Data, frame.Width, frame.Height, frame.Stride, frame.CapturedAtUtc));
                        failures = 0;
                        foreach (var c in WebcamBlackoutTuning.Report(policy.Blackout, found, stabilizer.Update(found, frame.CapturedAtUtc)))
                        {
                            Write(Format(Report(WebcamReport.Detection) with
                            {
                                DetectionClass = c.ClassName,
                                Confidence = Math.Round(Math.Clamp(c.Detection.Confidence, 0, 1), 4),
                            }));
                        }
                    }
                    catch (Exception ex) when (ex is DetectionInferenceException or InvalidFrameException)
                    {
                        if (++failures >= MaxConsecutiveInferenceFailures)
                        {
                            Write(Format(Report(WebcamReport.Error, WebcamReasons.InferenceFailed)));
                            return ExitFailed;
                        }
                    }
                    // Blackout analyses every frame (paced by the capture rate);
                    // log only samples one frame per detection interval.
                    if (!policy.Blackout) await Task.Delay(interval, stop.Token);
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
            }
            return Volatile.Read(ref faulted) ? ExitFailed : ExitStopped;
        }
    }
}

// Blackout mode must react before a photo can be taken, so it runs like the
// standalone live test (WebcamPrivacy/LiveTest) instead of the log-only
// sampling: every frame at 10 fps on two inference threads, a lower default
// cutoff so side-on and partly covered phones still count. A sure sighting
// (InstantThreshold) covers the screen on its own frame; a weak one needs 2
// sightings in the last 5 frames (about 0.2 s at 10 fps), so a single noisy
// frame does not. An admin's confidence_threshold still wins.
public static class WebcamBlackoutTuning
{
    public const int CaptureFps = 10;
    public const int InferenceThreads = 2;
    public const double DefaultThreshold = 0.15;
    // A sighting this sure covers the screen at once, without waiting for a
    // second frame; weaker ones still need ConfirmationHits in WindowFrames.
    public const double InstantThreshold = 0.30;
    public const int ConfirmationHits = 2;
    public const int WindowFrames = 5;
    public static readonly TimeSpan MaxObservationAge = TimeSpan.FromSeconds(2);
    // Screen returns this long after the last sighting.
    public static readonly TimeSpan ClearAfter = TimeSpan.FromSeconds(2);

    // What the worker reports for one frame: the stabilizer's confirmed
    // classes, plus in blackout mode any class seen at InstantThreshold or
    // above in this frame (its strongest box).
    public static IReadOnlyList<ConfirmedDetection> Report(bool blackout, IReadOnlyList<DetectionResult> frame, IReadOnlyList<ConfirmedDetection> confirmed)
    {
        if (!blackout) return confirmed;
        var instant = frame.Where(d => d.Confidence >= InstantThreshold)
            .GroupBy(d => d.ClassName, StringComparer.Ordinal)
            .Where(g => !confirmed.Any(c => c.ClassName == g.Key))
            .Select(g => new ConfirmedDetection(g.MaxBy(d => d.Confidence)!, 1, 1, IsNew: true))
            .ToList();
        return instant.Count == 0 ? confirmed : confirmed.Concat(instant).ToList();
    }

    public static StabilizerOptions Stabilizer() => new()
    {
        ConfirmationHits = ConfirmationHits,
        WindowFrames = WindowFrames,
        MaxObservationAge = MaxObservationAge,
    };
}
