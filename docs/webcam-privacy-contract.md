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
- Target: 2–5 FPS.
- Capture and inference must not block the main Windows agent.
- Frames remain in memory.
- Do not save frames by default.

## Detector Contract
Input: OpenCV frame (numpy-compatible image)

Output:

| Field          | Description                          |
|----------------|--------------------------------------|
| `class_name`   | One of the detection classes above   |
| `confidence`   | Detector confidence, 0.0–1.0         |
| `bounding_box` | Location of the object in the frame  |
| `timestamp`    | Time the frame was captured          |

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
- `detection_fps`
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
