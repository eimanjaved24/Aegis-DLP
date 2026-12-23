# Webcam test results

Run on 2026-12-20/21 on a Windows 10 development PC, on top of commit `e22e198` with the uncommitted integration work.

**No real camera was used, and no phone was detected by a real camera.** See `WEBCAM_HARDWARE_VALIDATION.md`.

## Automated tests

| Suite | Passed | Before the integration |
|---|---|---|
| Agent (`EndpointDlp.Agent.Tests`) | 1,706 of 1,706 | 1,663 |
| of these, webcam | 43 | 0 |
| Manager server (104 files) | 1,748 of 1,748 | 1,721 |
| of these, webcam | 26, plus 1 in the all-modules test | 0 |
| All modules together (included above) | 21 of 21 | 20 |
| Webcam capture library | 90 of 90 | 90 |
| Webcam detection library | 84 of 84 | 84 |
| Blackout library | 83 of 83 | 83 |
| Browser extension | 11 of 11 | 11 |
| Dashboard build | passes | passes |
| Dashboard lint | 1 warning, in `useAuth.jsx` | the same warning |
| Live demo build | 0 errors, 0 warnings | the same |

Four of the 83 blackout tests cover real screens. They pass by doing nothing unless a special setting is on. It was not
set, so **they prove nothing about a real screen**.

The first full server run was stopped by the development tool when the PC ran low on memory. It had no failures up to
then. The suite was run again from the start in four parts, one file at a time; the figures are from that run.

## What was exercised, and how

| Area | Real | Simulated |
|---|---|---|
| Worker process | The published executable with the real pretrained model and native libraries: starts, loads the model, reports a missing camera, exits 0.06 s after being told to stop | Camera number 15, which does not exist |
| Detection to report | Stabilizer, capture service, report format | Camera frames and model output |
| Sessions, lock, policy off, crash, stall, reconnect | The agent's gate, supervisor and helper code | Windows sessions and the worker process |
| Named pipe | Message format and connection rules | The pipe itself (in-memory stream) |
| Ingestion, console API, policy, incidents, risk, retention, access | Real routes and all 67 migrations on an isolated in-memory PostgreSQL (PGlite) | Events |
| Dashboard page and policy settings | Real components in headless Edge against those routes: stored events shown, detail opened, filter and sort, no images on the page | Events, sign-in, and the endpoint name list |

## Not tested

* Any real camera, Windows camera permission, USB unplugging, lock, sign-out or fast user switching on a real session.
* The service starting a helper and worker end to end. The installed agent was not replaced.
* Detection accuracy, CPU and memory over time.
* Camera-class detection by a model. The fine-tuned model is absent.
* Hosted Supabase. Migration 0067 has only run on PGlite.
* The full signed-in dashboard with the webcam page in its own layout.
