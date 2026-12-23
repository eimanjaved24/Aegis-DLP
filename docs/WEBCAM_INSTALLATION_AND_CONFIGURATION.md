# Webcam module: installation and configuration

Nothing here has been deployed. The order matters: **database, manager, dashboard, agents**.

## 1. Database

Apply `manager/supabase/migrations/0067_webcam_security.sql`. It needs 0056 to 0066 to be applied already. It only
adds things, can be run twice, and changes no stored policy version or hash.

Check: `select to_regclass('public.webcam_events'), public.prune_webcam_events(90);`

## 2. Manager

Deploy as usual. Optional settings in `.env`:

| Variable | Default | Meaning |
|---|---|---|
| `WEBCAM_RETENTION_DAYS` | 90 | Delete webcam events older than this (7-3650). Incidents and risk scores stay |
| `WEBCAM_PRUNE_INTERVAL_SECONDS` | 3600 | How often |

The default event-risk settings gained a weight for `webcam`, so new event-risk scores carry a new configuration hash.
Older scores stay valid, and each event is still counted once.

## 3. Dashboard

Build and deploy as usual. Admins, super admins and auditors get a **Webcam Security** page under Protection.

## 4. Agent

### Model files

The fine-tuned model is in git, so a new clone has it. The pretrained fallback is not. The build copies them from `WebcamPrivacy/LiveDemo/Model` into `WebcamModel\` beside the agent.
To use another folder: `dotnet publish agent -c Release -p:WebcamModelSource=C:\models`. Expected layout:

```
fine-tuned\webcam-detector-fine-tuned.onnx  + model-manifest.json    (phone and camera; in git)
pretrained\webcam-detector-pretrained.onnx  + model-manifest.json    (phone only; not in git)
```

The fine-tuned model is used when present. Only files whose SHA-256 is built into the agent
(`WebcamModelCatalog` in `agent/Services/Webcam/WebcamWorker.cs`) are loaded. Without one, the camera is never opened and the
console shows "Detection model is not installed". **Building on a machine without the model files succeeds without a
warning**, so check that the `publish` folder contains `WebcamModel`.

The models come from Ultralytics YOLOv8, which is AGPL-3.0 unless you hold an Enterprise licence. See
`WebcamPrivacy/LiveDemo/Model/fine-tuned/LICENSE-NOTICE.md`. Settle this before distributing the agent commercially.

### Install

`agent/install.ps1` as before; the native libraries and the model are part of the published folder. The package
grows from about 28 MB to about 138 MB (OpenCV, FFmpeg, ONNX Runtime, model). Only 64-bit Windows native files are included.

### Windows camera permission

Settings > Privacy > Camera: "Allow apps to access your camera" and "Allow desktop apps to access your camera" must be
on for the user. The agent never changes these settings. When access is refused the console shows "No camera, or it is in
use or not permitted": OpenCV cannot tell these cases apart.

## 5. Turn it on

Create a "Webcam security" policy (see `WEBCAM_POLICY_GUIDE.md`). It reaches an agent with the next policy poll.

## Checking one endpoint

Task Manager > Details shows `EndpointDlp.Agent.exe` up to three times: the service, the helper in the user's session,
and the webcam worker. The worker exists only while monitoring is allowed. Lock the computer and it goes away.

| Console shows | Look at |
|---|---|
| Nothing reported yet | Agent online? Policy acknowledged? Someone signed in at the computer itself, not by remote desktop? |
| No webcam | Cable, another program using the camera, the Windows permission, the camera number |
| Detection model is not installed | `WebcamModel\` missing from the install folder |
| Detection model failed its integrity check | The file is not the approved one, or is damaged |
| Detection process ended unexpectedly | The agent log (`[WEBCAM]`). It restarts by itself after 10 s, then more slowly up to 5 min |

## Turning it off

Disable the policy: the agent stops the worker at its next poll. To remove the module from the manager, disable the
policies first. The table can stay.

## Standalone demo

`WebcamPrivacy/LiveDemo` and the capture, detection and enforcement libraries are unchanged and still build and run on
their own. Two programs cannot normally use one camera at once, so turn the policy off before running the demo.
