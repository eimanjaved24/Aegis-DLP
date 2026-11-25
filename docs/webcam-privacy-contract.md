# Aegis-DLP Webcam Privacy Protection — Integration Contract

Shared interface document for the webcam privacy module. Every teammate
working on this module codes against this contract. Change it only by
agreement, in its own commit, before changing code that depends on it.

## Module Purpose
Detect smartphones and cameras using the computer's webcam to help prevent
unauthorized visual capture of sensitive information displayed on screen.

## Pipeline
1. Webcam Capture → OpenCV
2. Detection → YOLOv8-nano
3. Privacy Decision → Detection event / policy
4. Enforcement → Windows blackout overlay

## Detection Classes
- `phone`
- `camera`

## Capture
- Target: 2–5 FPS (`capture_fps`, default 3).
- Capture and inference must not block the main Windows agent.
- Frames remain in memory.
- Do not save frames by default.
- Frames are delivered at the configured `frame_width` x `frame_height`
  (default 640x480). If a camera ignores the requested size the capture
  module resizes by stretching (no letterbox), so choose a size that matches
  the camera's aspect ratio (e.g. 640x360 for 16:9) or objects look squashed.

## Detector Contract
Input: a BGR24 frame. The agent is C#, so frames are managed byte arrays, not
OpenCV/numpy objects, and the detector never sees a native image handle.

| Field       | Description                                                        |
|-------------|--------------------------------------------------------------------|
| `data`      | `byte[]`, 3 bytes per pixel in B,G,R order, row-major, top row first |
| `width`     | Frame width in pixels                                              |
| `height`    | Frame height in pixels                                             |
| `stride`    | Bytes per row. Currently `width * 3` (no padding); consumers must read it, not assume it |
| `timestamp` | UTC time the frame was read from the camera                        |

Frame rules:
- The buffer stays valid for as long as the consumer holds it. Consumers treat
  it as **read-only**: the same frame object can reach other subscribers.
- Consume frames on one dedicated thread (latest-frame interface). Do not run
  detection inside the capture module's frame event, which runs on the capture
  thread. When detection is slower than capture, the capture module drops older
  frames; the count is reported in its status.
- Neither module references the other. The integration step maps the capture
  frame to the detector input; it is the only code that references both.

Output (one result per detection; a frame can have several, or none):

| Field          | Description                                                        |
|----------------|--------------------------------------------------------------------|
| `class_name`   | One of the detection classes above                                 |
| `confidence`   | Detector confidence, 0.0–1.0                                       |
| `bounding_box` | Pixels in the input frame: `x`, `y` (top-left origin), `width`, `height` |
| `timestamp`    | Time the frame was captured (copied from the input frame)          |
| `model_name`   | Name/identifier of the model that produced the detection           |

## Privacy Event Contract

| Field            | Description                                   |
|------------------|-----------------------------------------------|
| `event_id`       | Unique event identifier                       |
| `detection_type` | Detection class that triggered the event      |
| `confidence`     | Confidence of the confirming detection        |
| `detected_at`    | Time of the confirmed detection               |
| `camera_id`      | Webcam that produced the detection            |
| `action`         | Action taken (e.g. blackout, log only)        |
| `reason`         | Why the action was taken                      |

## Enforcement
- Blackout overlay can be triggered by a confirmed detection event.
- Overlay must be reversible.
- Overlay must not permanently lock the machine.
- Provide a failsafe restore mechanism.
- Do not disable Task Manager, keyboard shortcuts, or Windows recovery
  mechanisms.

## Policy Configuration
- `enabled`
- `target_detection_classes`
- `confidence_threshold`
- `consecutive_detection_threshold`
- `detection_fps` (detector throttle; must not exceed `capture_fps`, and
  `capture_fps` is the 2–5 rate at which the capture module produces frames)
- `blackout_enabled`
- `blackout_duration`
- `cooldown_seconds`

## Development Rules
- Each teammate owns a separate module.
- Do not edit another teammate's module.
- Use mocks and interfaces for cross-module communication.
- Do not create a second webcam watcher in the main agent.
- No captured frames or raw images should be transmitted to the server.
- Only privacy detection metadata should be logged.
- All tests must use synthetic data where possible.

## Repository Conventions (how this fits the existing codebase)
These follow the patterns every other module in this repo already uses, so
the webcam work merges without conflicts:

- **Policy config storage:** like `network_config` (migration
  `0043_network_monitoring.sql`), the policy settings above belong in one
  JSONB column on `public.policies` (e.g. `webcam_config`), checked by a
  `*_config_is_valid(cfg jsonb)` function and a table constraint.
- **Migrations:** the last migration on `main` is `0051_ueba_job_lock.sql`.
  Agree on who takes the next number (`0052_...`) before writing one, so
  two branches don't claim the same number.
- **Module docs:** per-module reference goes in `docs/<module>.md` (e.g.
  `docs/network-monitoring.md`), and this contract stays the single source
  of truth for the interfaces.
