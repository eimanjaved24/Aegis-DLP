# Webcam hardware validation

**Status: not done.** No check below has been run with a real camera. Everything tested so far used synthetic events,
fake cameras, or a camera number that does not exist (`WEBCAM_TEST_RESULTS.md`).

Use a **test computer or a virtual machine with a USB camera passed through**, not your main workstation. Nothing here
blanks the screen. Do not run the blackout tests as part of this.

## Before you start

* Migration 0067, the manager and the dashboard run in a **test** environment, and the test agent is enrolled there.
* Tell everyone who could walk into view.
* Policy: "Webcam security" for this one device, `raise_incidents` on, other settings at their defaults.
* Note the agent version, camera, Windows version, lighting and the model shown on the page.

Useful in PowerShell (the worker is the newest of the three):

```powershell
Get-CimInstance Win32_Process -Filter "Name='EndpointDlp.Agent.exe'" |
  Select-Object ProcessId, SessionId, @{n='MB';e={[int]($_.WorkingSetSize/1MB)}}, CommandLine
```

Expect the service in session 0, and the helper and the worker in the user's session, **never a worker in session 0**.

## Checks

Write down the actual result. A check that was skipped is "not run", not "passed".

| # | Do | Expect | Result |
|---|---|---|---|
| 1 | Plug in the USB webcam, sign in at the computer, enable the policy | Camera light on; "Monitoring started" with model and class; page shows "Monitoring" | |
| 2 | Turn off the Windows camera permission for desktop apps | "No camera, or it is in use or not permitted"; monitoring returns after it is turned on again (retry every 30 s) | |
| 3 | Policy disabled, then enabled | Worker process gone and light off; then both back | |
| 4 | Nobody in view for 10 minutes | No detections | |
| 5 | Hold a phone up facing the camera, about 50 cm away, for 10 s. Repeat 20 times | "Phone detected" within a few seconds. Count found and missed | |
| 6 | The same at 1 m, at an angle, in dim light, with a dark phone | Record the numbers | |
| 7 | False alarms: 10 minutes each with a mug, remote control, notebook, calculator, hand near face, normal work | Count detections per hour | |
| 8 | Keep the phone in view for 3 minutes | One event at once, then one summary per minute with a count; **one** incident | |
| 9 | Unplug the webcam | "Camera disconnected" once, not repeatedly | |
| 10 | Plug it back in | "Monitoring started" within about 30 s | |
| 11 | Lock the computer | Light off within seconds; "Computer locked"; no detections while locked | |
| 12 | Unlock | Monitoring starts again | |
| 13 | Sign out, then sign in as another user | "User signed out..."; new events name the new user | |
| 14 | Connect by remote desktop | No monitoring for the remote session | |
| 15 | Use the camera in a video call during monitoring | Record which program wins and how each behaves | |
| 16 | Let it run for 1 hour: CPU and memory of the worker every 10 minutes | Steady memory. Record the numbers | |
| 17 | Disconnect the network for 10 minutes, show the phone, reconnect | The events arrive with their original times, once each | |
| 18 | End the worker process in Task Manager | "Detection process ended unexpectedly"; restarts after 10 s; clipboard and browser protection unaffected | |
| 19 | Look in `%ProgramData%\EndpointDLP`, the agent log and the event details | No image anywhere | |
| 20 | Compare one event in the console with what happened | Right endpoint, user, session, time, policy version | |

Camera detection can be tested only with the fine-tuned model installed. Then repeat 5 to 8 with a camera.

## Deciding

Before using it for more than one device, agree in advance on the share of phones found (5 and 6) and the false alarms per
working day (7) that are acceptable. The model card's figures for the pretrained model are 51% found at about 9% false
alarms on its author's photos, so expect to miss phones.
