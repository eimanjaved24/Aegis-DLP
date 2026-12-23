# Webcam security architecture

Log-only monitoring. Nothing in this module blocks, covers or locks anything.

```
 user's session (console, unlocked)                         Session 0 (service, LocalSystem)
 ------------------------------------                       ---------------------------------
 camera -> webcam worker (child process)
           WebcamCaptureService  (existing)
           WebcamDetectionEngine (existing)
           DetectionStabilizer   (existing)
               | stdout, one JSON line per report
               v
           session helper  -- named pipe, existing -->      SessionHelperConnection
           WebcamHelperSensors    webcam_report             -> WebcamDetectionService
                                                               (evaluator, throttle, attribution)
                                                            -> WebcamEventQueue (encrypted)
                                                            -> WebcamEventUploader
                                                                     | HTTPS, agent token
                                                                     v
           dashboard  <--  GET /api/webcam-events  <--  manager  POST /api/agents/webcam-events
                                                         -> webcam_events -> trigger -> incident -> alert
                                                         -> recordRisk    -> event_risk_scores
```

## Decisions

**Capture in the user's session.** Session 0 has no access to the user's camera consent and should not hold a camera
open for someone else's session. The existing supervisor already starts one helper in each active session.

**A child process for the camera.** The helper starts the same executable with `--internal-webcam-worker`. A crash or a
hang in a camera driver or in ONNX Runtime ends only that process. Stopping it releases the camera and the model's memory.
Its only channels are its own inherited stdin/stdout, so there is no new endpoint to impersonate. It ends when stdin
closes, so it cannot outlive the helper.

**IPC.** The helper pipe is unchanged: random name, ACL for that user and the service, peer process id and session
check, handshake, strict message schema, size and rate limits. One message was added, `webcam_report`, and one optional
policy part. A detection that arrives while the policy part is off is dropped.

**Who may be captured.** Only the session that `ConsoleAttribution.Decide` accepts: active, unlocked, at the physical
console, with a known non-service user. Remote sessions are refused, because the camera would show somebody other than
the remote user. If Windows does not say whether a session is locked, nothing is captured. Lock and unlock notifications
wake the supervisor; its five-second poll is the fallback.

**No image leaves the worker.** The worker's report type has no field for one, the pipe rejects unknown fields, the
manager rejects unknown fields, and the table has no column for one.

## Lifecycle

| Situation | Result |
|---|---|
| Policy off, user excluded, session locked, remote or disconnected | Worker stopped, camera released |
| Model missing or wrong hash | The camera is never opened; `webcam_detection_error` |
| Camera missing, busy or refused | `webcam_unavailable`; retried every 30 s |
| Camera returns | `webcam_monitoring_started` |
| Worker crashes or sends no heartbeat for 60 s | Killed; restarted after 10 s, doubling up to 5 min |
| Five failed inferences in a row | Worker exits; same backoff |
| Logoff | Helper and worker end; `webcam_monitoring_stopped` |

## Throttling

Per session and class: the first confirmed detection is sent at once. Later ones inside the throttle window (60 s by
default) are counted. When the window ends, one event carries that count in `recurrence_count` with `first_seen_at` and
`last_seen_at`. A different class or session is never held back, and after a quiet window the next detection is sent at once.

## Incidents, alerts and risk

* A detection creates a row in the existing `incidents` and `alerts` tables, through the same trigger pattern as the other modules.
* One incident per endpoint, session and class in each `incident_window_minutes` (15 by default). Later events link to the same incident.
* Severity comes from the stored policy, not from the agent.
* The `incidents` table is readable by every console role, as for all modules, so a webcam incident says what was seen but not who was there. Names are only in `webcam_events`, which read_only cannot read.
* Event risk: `recordRisk('webcam')`. Severity follows the detection: **medium** for a phone or camera, since it shows an opportunity and not a leak. Confidence maps from the model score (0.80 and above is high, 0.50 and above medium, otherwise low). Status events are not scored.
* A user is attributed only when the console user is known. Detections of one class in one session and hour count as one activity, like one print job.
* Scores feed the existing user, device and session risk. The values are uncalibrated, like the other event-risk weights.
* Central engine: with migration 0085, webcam events reach the Security Intelligence timeline and can be part of a correlated incident. A detection is **medium** there too.
* **Not done:** webcam events are not a UEBA *behaviour baseline* source. That needs `webcam_events` in `ueba_source_batch()`, in `ueba_events_source_check`, in `lib/ueba/constants.js` and a mapper in `normalize.js`. A detection is a finding, not a habit, so a per-user baseline of it has little meaning.

## Blackout boundary

`WebcamPrivacy/Enforcement` is **not referenced** by the agent, and a test fails if that changes. Read from its code:

| Question | Answer |
|---|---|
| What it does | Covers the local displays with full-screen topmost WPF windows |
| Reversible | Yes: Esc, Ctrl+Shift+R, a lifetime limit, or ending the process |
| Risks | Hides other windows, including security prompts, emergency information and assistive tools; a false detection interrupts work |
| Privileges | None beyond the user's session |
| Limits | Does not cover the secure desktop, and a user can end the process |
| Verified | Unit tests only. The four real-screen tests have not been run |

Before it could be enabled: the fine-tuned model measured on real users, a hardware run on several monitors, an
accessibility and emergency-use review, its own policy type with separate approval, an adapter in the Central
Enforcement Engine, and a confirmed result instead of a claimed one.
