# Webcam Capture Engine (Aegis-DLP)

Step 1 of the Webcam Privacy pipeline:

    Webcam Capture (this module) -> YOLO detection -> privacy decision -> blackout overlay

This module only **gets frames from the webcam**. It does not detect anything,
enforce anything, talk to the server, or touch any existing agent code. A
detector asks it for frames and never needs to know how the camera was opened.

## What it does

- Finds cameras and opens the one you pick (`preferred_camera_id`).
- Captures at 2-5 FPS (default 3) on its own background thread.
- Keeps a small, bounded buffer. If the detector is slower than capture, old
  frames are dropped and only the newest one is kept (no growing queue).
- Survives unplugging: releases the camera, then retries every
  `reconnect_interval` seconds (if `reconnect_enabled`).
- Stops cleanly: `StopAsync` / `Dispose` always release the camera.
- Reports status (state, counters, last error) at any time.

## Where it lives and why

`WebcamPrivacy/Capture/` at the **repo root**, next to `agent/` and `tools/`,
with its own `.csproj`. It is deliberately **not** inside `agent/`: the agent
project compiles every `.cs` file under `agent/`, so files placed there would be
built into the agent without the OpenCV package (build break) and without
touching the agent project file, which this task forbids.

    WebcamPrivacy/Capture/
      EndpointDlp.WebcamCapture.csproj   library (net8.0-windows, same as the agent)
      WebcamCaptureService.cs            the engine (public API)
      WebcamCaptureOptions.cs            settings + validation + JSON parsing
      WebcamFrame.cs                     frame + WebcamFrameEventArgs
      WebcamCaptureStatus.cs             status + state enum
      WebcamDeviceInfo.cs                discovered camera
      WebcamFrameBuffer.cs               bounded newest-frame buffer
      IWebcamProvider.cs                 hardware abstraction (fakeable)
      OpenCvWebcamProvider.cs            the ONLY file that uses OpenCV
      Tests/                             xunit tests + fake camera (no webcam needed)

## Dependencies

| Package | Why |
|---|---|
| `OpenCvSharp4` + `OpenCvSharp4.runtime.win` | camera access (native OpenCV for Windows) |
| `Microsoft.Extensions.Logging.Abstractions` | optional logging (same major version the agent already uses) |

Versions in the csproj were **not verified against nuget.org** when written (no
network in the authoring environment). Run `dotnet restore` and bump if needed.
No Python is used anywhere.

## Configuration

JSON keys match `docs/webcam-privacy-contract.md` style (snake_case). Parse with
`WebcamCaptureOptions.TryParse(json, ...)` or build the record in code.

| Key | Default | Allowed | Notes |
|---|---|---|---|
| `enabled` | `false` | true/false | When false the camera is **never** opened |
| `preferred_camera_id` | `0` | 0-15 | OpenCV device index |
| `capture_fps` | `3` | 2-10 | |
| `frame_width` | `640` | 160-1920 | frames are resized to this if the camera ignores the request |
| `frame_height` | `480` | 120-1080 | |
| `reconnect_enabled` | `true` | true/false | |
| `reconnect_interval` | `5` | 1-300 (seconds) | |
| `buffer_size` | `2` | 1-10 | max frames held in memory |

Invalid values are handled safely: `Validate()` lists every problem, and the
service always runs on `Normalize()`d settings (values clamped into range, e.g.
`capture_fps: 30` becomes `10`). Unparseable JSON gives the safe defaults
(disabled), never an enabled camera. Settings are fixed once the service is
created; to apply a policy change, stop and create/start a new service.

## API

```csharp
var cameras = service.GetAvailableCameras();       // scan (cached while capturing)
WebcamCaptureStatus s = await service.StartAsync(); // returns after the first open attempt
await service.StopAsync();                          // camera released when this returns
WebcamCaptureStatus now = service.GetStatus();
service.Dispose();                                  // or: await using

// getting frames (pick one):
service.FrameCaptured += (_, e) => { /* e.Frame, runs on the capture thread: keep it SHORT */ };
WebcamFrame? f = await service.WaitForFrameAsync(token);  // newest frame, waits if none
bool got = service.TryTakeLatestFrame(out WebcamFrame? f2); // newest frame, no waiting
service.StatusChanged += (_, status) => { };
```

`StartAsync` result:
`Running` = frames flowing; `Reconnecting` = camera not available yet, still
retrying; `Faulted` = gave up (reconnect off); `Disabled` = policy off, camera
never touched.

### Frame format (what the YOLO detector gets)

`WebcamFrame`: `Data` (byte[]), `Width`, `Height`, `Stride` (= Width*3),
`PixelFormat` = `Bgr24`, `CameraId`, `Sequence`, `CapturedAtUtc`.

- 8-bit, BGR, tightly packed, top row first, exactly `Width*Height*3` bytes
  (OpenCV's `CV_8UC3` layout, which is the "OpenCV frame" the contract asks for).
- Treat `Data` as **read-only**: the same frame object can reach several consumers.
- It is a managed array: nothing native to dispose, valid as long as you hold it.
- `CapturedAtUtc` is the contract's `timestamp`; `CameraId` feeds the privacy event's `camera_id`.

## Sample usage

```csharp
using EndpointDlp.WebcamPrivacy.Capture;

var options = new WebcamCaptureOptions { Enabled = true, CaptureFps = 3, PreferredCameraId = 0 };
await using var capture = new WebcamCaptureService(options);   // real OpenCV camera

var status = await capture.StartAsync();
if (status.State is WebcamCaptureState.Disabled or WebcamCaptureState.Faulted)
{
    Console.WriteLine($"No capture: {status.State} {status.LastError}");
    return;
}

using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
while (!cts.IsCancellationRequested)
{
    WebcamFrame? frame = await capture.WaitForFrameAsync(cts.Token); // always the newest
    if (frame is null) break;                                        // service was disposed

    // hand to the detector, e.g. (OpenCvSharp; exact helper name depends on version):
    // using var mat = Mat.FromPixelData(frame.Height, frame.Width, MatType.CV_8UC3, frame.Data);
    Console.WriteLine(frame);                                        // metadata only
}

await capture.StopAsync();
```

## How another module consumes frames

Detector loop (slow inference is fine; it just skips older frames):

```csharp
while (!token.IsCancellationRequested)
{
    var frame = await capture.WaitForFrameAsync(token);
    if (frame is null) break;
    var detections = detector.Detect(frame);   // YOLO teammate's code
    // ... privacy decision / enforcement
}
```

`FramesDropped` in the status tells you how many frames the detector skipped.

## Testing without a webcam

All logic except the OpenCV calls runs against `IWebcamProvider`. The tests use
a scripted fake camera (can "unplug", fail reads, throw, refuse to open) and a
fake wait function, so they run in about a second and never need hardware.

    dotnet test WebcamPrivacy/Capture/Tests

Covers: option validation and clamping, FPS range and pacing, start/stop/restart,
cancellation, buffer limit, frame dropping, disconnect, reconnect, reconnect
interval, resource release on stop/dispose, and privacy guards (no disk or
network APIs in the module, no image files created).

Own mock: implement `IWebcamProvider` / `IWebcamDevice` and pass it as the second
constructor argument.

### Manual check with a real camera (do this once on Windows)

`OpenCvWebcamProvider` is the one part the automated tests cannot cover.

1. Run the sample usage above on a machine with a webcam; confirm frames arrive and the camera light turns on.
2. Call `StopAsync()`; confirm the light turns **off** and another app (e.g. Camera app) can open the camera.
3. Unplug the camera while running; confirm status goes to `Reconnecting`, replug, confirm it returns to `Running`.
4. Confirm the received frame is really `frame_width x frame_height` and looks right (not blue/red swapped).

## Privacy behavior

- Frames exist only in memory, in a buffer of at most `buffer_size` frames; `StopAsync` empties it.
- The module never writes images to disk, never sends them anywhere, and has no networking references (a test checks this).
- Logs contain state changes, camera index and counters only. `WebcamFrame.ToString()` prints metadata, never pixels.
- Native OpenCV images are copied to a managed array and released immediately, on every read.
- Camera use is visible and controllable: `Start/Stop`, `GetStatus().CameraInUse`, `StatusChanged`.
- `enabled = false` (the default) means the camera is never opened.

## Connecting it to the main agent (integration points, NOT done here)

These need edits outside this module, so they are documented, not applied:

1. **Reference the library** from `agent/EndpointDlp.Agent.csproj`:
   `<ProjectReference Include="..\WebcamPrivacy\Capture\EndpointDlp.WebcamCapture.csproj" />`
   (both are `net8.0-windows`; a plain `net8.0` library would be rejected). Do not move this module under `agent/`.
2. **Run it in the interactive-session helper, not the service.** The agent's main process runs as a Windows service (session 0), which generally cannot use the camera. The repo already has a per-user-session helper (`SessionHelperHost` in `agent/Services/SessionHelperClient.cs`, used for clipboard). Create the one `WebcamCaptureService` there. This also satisfies "do not create a second webcam watcher in the main agent".
3. **Policy:** add `webcam_config` (JSONB) to `public.policies` per the contract, pass it to the helper with the other policy fields, parse with `WebcamCaptureOptions.TryParse`, and on a policy change stop the old service and start a new one with the new options. Note the contract lists `detection_fps` while this module's setting is `capture_fps`; agree on one name before the policy column is written.
4. **Detector and overlay** (other teammates) subscribe to frames via `WaitForFrameAsync`. Only privacy event metadata (never frames) may go to the backend.

## Known limits

- OpenCV cannot read camera friendly names; devices are listed as "Camera N".
- Discovery briefly opens each index, so it is skipped while capturing (a cached list is returned).
- `preferred_camera_id` is strict: if that camera is unavailable the engine retries it; it does not silently switch to another camera.
- Some drivers ignore the requested resolution or keep a frame queue; the engine resizes, and asks for a 1-frame driver buffer where supported.
- If a driver call hangs, `StopAsync` waits 5 s, then reports `Faulted`; the camera is released as soon as that call returns.
