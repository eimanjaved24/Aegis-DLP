# Webcam phone/camera detector (C#)

Takes one BGR24 frame, returns the phones/cameras in it. It knows nothing about how
the webcam works or what enforcement does with the result.

```
capture module  ->  [adapter]  ->  WebcamDetectionEngine.Detect  ->  DetectionStabilizer  ->  enforcement
 (Teammate 1)     (integration)          raw detections            confirmed detections      (Teammate 3)
```

## Layout
| Path | What |
|---|---|
| `Detection/` | library `EndpointDlp.WebcamPrivacy.Detection` (net8.0, ONNX Runtime CPU) |
| `Detection.Tests/` | xUnit tests (81; no model file and no webcam needed) |
| `Detection.Benchmark/` | console that times the full `Detect()` call on this machine and can check parity with the Python reference |
| `../tools/webcam-detection/` | Python: dataset prep, fine-tune, ONNX export, benchmark |

The projects live **outside `agent/`** on purpose. `EndpointDlp.Agent.csproj` globs every `**/*.cs`
under `agent/`, so a project nested there would be compiled into the agent (and break its build).
The same applies to any other module placed under `agent/`.

## Build and test
```powershell
cd webcam-privacy
dotnet build Detection\EndpointDlp.WebcamPrivacy.Detection.csproj
dotnet test  Detection.Tests\EndpointDlp.WebcamPrivacy.Detection.Tests.csproj
```
Optional end-to-end check of the real ONNX path:
```powershell
$env:WEBCAM_DETECTION_MODEL = "G:\Aegis-dlp\tools\webcam-detection\export\webcam-detector-pretrained.onnx"
dotnet test Detection.Tests
```

## Benchmark and parity
```powershell
dotnet run -c Release --project webcam-privacy\Detection.Benchmark -- --model <path.onnx> --iterations 100 --threads 2
```
Reports measured latency (mean/p50/p95/max), FPS, memory and hardware. Without `--raw` it uses a synthetic frame
(latency only). For a parity check on a real photo see `tools/webcam-detection/README.md`.

## Usage
```csharp
var engine = WebcamDetectionEngine.Create(new DetectionOptions
{
    ModelPath = @"WebcamModel\webcam-detector-pretrained.onnx",   // model-manifest.json beside it
    PinnedSha256 = WebcamModelManifest.Sha256,                    // pin in compiled code, like EmailModelManifest
    ConfidenceThreshold = 0.30,
});
var stabilizer = new DetectionStabilizer();   // defaults: 2 hits in the last 3 frames, 5 s cooldown

// ONE consumer thread, fed with the capture module's latest frame:
var frame = await capture.WaitForFrameAsync(token);
var df = new DetectionFrame(frame.Data, frame.Width, frame.Height, frame.Stride, frame.CapturedAtUtc);
foreach (var c in stabilizer.Update(engine.Detect(df), df.TimestampUtc))
    if (c.IsNew) { /* hand c.Detection (class, confidence, box, timestamp, model name) to enforcement */ }
```
Do not call `Detect` inside the capture module's frame event (it runs on the capture thread).

## Frame input
BGR24, 3 bytes/pixel (B,G,R), row-major, top row first, `StrideBytes` bytes per row (read it, do not
assume `Width*3`), UTC capture timestamp. Any resolution; the detector letterboxes to the model size.
The buffer is only read and never kept. Make the capture size match the camera's aspect ratio so
objects are not stretched.

## Output (`DetectionResult`)
`ClassName` (`phone`/`camera`), `Confidence` 0-1, `BoundingBox` (pixels in the input frame, top-left
origin), `Timestamp` (copied from the frame), `ModelName` (e.g. `webcam-detector-pretrained`).

## Configuration
`DetectionOptions`: `ModelPath`, `ManifestPath`, `PinnedSha256`, `ConfidenceThreshold` (0.30),
`IouThreshold` (0.45), `TargetClasses`, `MinBoxAreaFraction` (0.0005), `MaxBoxAreaFraction` (0.95),
`CompeteWithOtherClasses` (true), `IntraOpThreads` (2). `StabilizerOptions`: `ConfirmationHits` (2), `WindowFrames` (3),
`MaxObservationAge` (3 s), `Cooldown` (5 s), `MinHitConfidence` (0). Invalid values throw
`ArgumentException` at construction; nothing is silently clamped.

## Competing with look-alike classes
With `CompeteWithOtherClasses = true` (default) every model class is scored and a phone/camera is reported only if a wanted
class wins, so a model that knows `remote`, `book`, `laptop` (e.g. COCO) does not report a TV remote as a phone. On the author's
webcam photos this cut false alarms on empty-desk shots from about 90% to 7% with the COCO model. A 2-class model has no
look-alike classes, so it gains nothing; set it to `false` there to keep the old "score only wanted classes" behaviour.

## Stability layer
A class is **confirmed** when seen in >= `ConfirmationHits` of the last `WindowFrames` processed frames
(within `MaxObservationAge`). One weak detection never confirms. `IsNew` is true on the transition to
confirmed, at most once per `Cooldown`; while the object stays, results continue with `IsNew = false`.
Windows count processed frames, so behaviour is the same at 2 or 5 FPS. The stabilizer only reports;
whether to black out the screen is the enforcement module's decision.

## Errors (all derive from `WebcamDetectionException` except invalid frames)
| Exception | When | Suggested handling |
|---|---|---|
| `ModelUnavailableException` | model/manifest missing | disable the feature, report status |
| `ModelInitializationException` | hash mismatch, bad manifest, runtime load failure, unsupported classes | disable, alert (possible tampering) |
| `DetectionInferenceException` | inference failed / unusable output | skip frame, count, back off |
| `InvalidFrameException` (`ArgumentException`) | bad frame passed in | caller bug |

## Model
The engine loads the model from **verified bytes** (hash checked, then loaded from memory, so the file
cannot be swapped in between). `model-manifest.json` (written by `export_onnx.py`) declares `status`
(`pretrained` or `fine-tuned`), input size and the class map. Pretrained COCO weights detect **phones
only** (`{"67":"phone"}`); asking for `camera` on that model fails at startup instead of silently never
detecting. Only the wanted classes are scored, so an object the model rates "remote 0.40 / cell phone 0.35"
still counts as a phone.

## Privacy
Frames stay in memory: nothing is written to disk, logged or sent. The code logs nothing at all.
Native resources are released on `Dispose`.

## Integration points (nothing outside this folder was changed)
1. Add a `ProjectReference` from the agent to this library and ship the `.onnx` + `model-manifest.json`
   in a `WebcamModel\` folder next to the exe (same pattern as `PhishingModel\`).
2. Pin the model SHA-256 in a compiled `WebcamModelManifest` class and pass it as `PinnedSha256`.
3. The integration step maps the capture frame to `DetectionFrame` (one line, shown above) and
   feeds confirmed detections to the enforcement module.
4. Policy fields `confidence_threshold`, `detection_fps` and `cooldown_seconds` map to
   `ConfidenceThreshold`, the consumer loop's throttle, and `StabilizerOptions.Cooldown`.

## Known limitations
- Not yet fine-tuned: only phones are detected until a camera dataset is trained (see tools/webcam-detection).
- Public photos differ from a webcam's desk view; expect misses on small, angled or far phones.
- Rectangular objects such as books, remotes and tablets can be false positives; that is what the
  confirmation window and `MinBoxAreaFraction` are for.
- The ONNX Runtime path (`OnnxInferenceBackend`) was written against the documented API but not run
  by its author; run the smoke test above once on a real model.
