# Webcam integration audit

State of the repository at `e22e198` (main), before the integration.

> Re-checked on 2026-12-22 at `37c5d23`, after the risk-engine merge. The integration described in
> `WEBCAM_INTEGRATION_ARCHITECTURE.md` is committed (`fb03c59`) and still wired up. Two console defects were found
> and fixed: the Live Map drew webcam and screenshot incidents as **USB**, and the Charts radar left both out.

## What exists and works

| Component | Location | State |
|---|---|---|
| Capture engine | `WebcamPrivacy/WebcamPrivacy/Capture` | Library, 90 tests. OpenCvSharp, 2-5 FPS, bounded buffer, reconnects. Off unless `Enabled` is set. |
| Detector | `webcam-privacy/Detection` | Library, 84 tests. YOLOv8n through ONNX Runtime; checks the model's SHA-256. |
| Stabilizer | `webcam-privacy/Detection/DetectionStabilizer.cs` | Confirms a class seen in 2 of the last 3 frames. |
| Blackout overlay | `WebcamPrivacy/Enforcement` | Library, 83 tests. See `WEBCAM_INTEGRATION_ARCHITECTURE.md`, "Blackout boundary". |
| Live demo | `WebcamPrivacy/LiveDemo` | Standalone program joining the three. Not committed. |
| Contract | `docs/webcam-privacy-contract.md` | Earlier agreement: no frames leave the endpoint, no second webcam watcher. |

## What was standalone

All of it. The agent, the manager, the database and the dashboard had no reference to the webcam code: no policy
type, no event, no table, no page. A detection was printed on the demo's console and went nowhere.

## What needed integrating

Policy type, session gating, capture in the user's session, IPC, event contract, queue and upload, ingestion,
storage, incident/alert, event risk, dashboard, tests.

## Reusable interfaces (reused, not copied)

| Need | Existing part |
|---|---|
| Run in the user's session | `SessionHelperSupervisor` + the per-session helper |
| Authenticated IPC | `SessionHelperPipe` (ACL, peer pid/session check), `SessionHelperConnection` (handshake, rate limit, policy check per message) |
| Who is at the machine | `IWindowsUserSessions`, `ConsoleAttribution.Decide` |
| Lock / unlock | `SessionChangeNotifications` |
| Policy and provenance | `PolicyWorker`, `PolicyEvaluationService`, migrations 0059 / 0060 |
| Offline delivery | `EncryptedEventQueue<T>` (DPAPI), `ManagerApiClient` with the agent's bearer token |
| Server | `routes/agents.js` ingestion pattern, `policyProvenance.js`, `logAuditAction` |
| Incident / alert | An insert trigger on the event table writes to `incidents` and `alerts`, as every other module does |
| Risk | `recordRisk` in `lib/ueba/risk/eventRiskStore.js` |

## Dependencies and model

* Native libraries: OpenCV (`OpenCvSharp4.runtime.win` 4.10) and ONNX Runtime 1.22. They now ship with the agent.
* Present: `webcam-detector-pretrained.onnx` (12.85 MB, SHA-256 `6ac28498...`), **phone only**.
* Absent: `webcam-detector-fine-tuned.onnx` (phone + camera, SHA-256 `5c8f4510...`). Nothing here can detect a camera until it is supplied.
* Model files are not in git and are derived from Ultralytics YOLOv8 (**AGPL-3.0** unless an Enterprise licence is held). That has to be settled before distribution.

## Detection limitations

* The pretrained model misses many phones. The model card records 51% of phones found at about 9% false alarms on the author's photos. The fine-tuned model found 20 of 23 phones in a small test set.
* A detection says "something like a phone was in view". It does not show that the phone took a picture.
* OpenCV reports cameras only by number, and cannot tell "in use", "not connected" and "permission denied" apart.

## Conflicts found

* A policy column must be added to `policy_content()`, `policy_rollback()` and the JavaScript mirror. Adding a key for every policy would change every stored content hash, so the new key is present only when set.
* The session helper also protects the clipboard, screenshots and browsers. A crash in a camera driver inside it would stop those too, so capture runs in a child process.
* `routes/incidents.js` accepted only ten sources as a filter and was missing `network` and `screenshot`, which the database allows. The webcam source had to be added to the same list.
* `agent/EndpointDlp.Agent.csproj` compiles everything below `agent/`, so the webcam libraries stay outside and are referenced as projects.
