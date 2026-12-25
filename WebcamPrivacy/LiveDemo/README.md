# Live webcam privacy demo

Joins the three webcam modules in one program: the capture engine (`WebcamPrivacy/WebcamPrivacy/Capture`),
the detector (`webcam-privacy/Detection`) and the blackout overlay (`WebcamPrivacy/Enforcement`).
When a phone is confirmed in 2 of the last 3 frames, the main screen is covered.

It is a separate program in the signed-in user's session. It is **not** part of the agent service,
has no policy, and sends nothing to the manager, so detections do not appear on the dashboard.
Frames stay in memory: none are saved, logged or sent.

## Model files (only the fine-tuned one is in git)

| Folder | Files | Finds |
|---|---|---|
| `Model\fine-tuned\` (used first) | `webcam-detector-fine-tuned.onnx`, `model-manifest.json` | phones and cameras |
| `Model\pretrained\` (fallback) | `webcam-detector-pretrained.onnx`, `model-manifest.json` | phones only, less reliably |

The fine-tuned file must match the SHA-256 in `tools/webcam-detection/MODEL_CARD.md` or it is refused.
The pretrained one is made with `tools/webcam-detection/export_onnx.py`.

## Run

Double-click `run-webcam-demo.bat`, or pass options:

| Option | Meaning |
|---|---|
| `--log-only` | report detections, never cover the screen |
| `--camera 1` | use another camera |
| `--threshold 0.3` | raise it if there are false alarms, lower it if phones are missed |
| `--duration 8` | longest blackout, in seconds |
| `--image photo.jpg` | use a picture instead of the webcam |
| `--seconds 10` | stop by itself |

Restore the screen at any time with **Esc** or **Ctrl+Shift+R**. Stop the program with Ctrl+C.
