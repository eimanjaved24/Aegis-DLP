# Model card: Aegis-DLP phone/camera detector (`webcam-detector-fine-tuned`)

**Status: fine-tuned** from the official pretrained YOLOv8-nano weights. Strong on the Open Images test split, but a first
test on real laptop-webcam photos was **weak** (see "Real-webcam evaluation"). **Not ready to drive enforcement on its own.**

## What it is
| | |
|---|---|
| Architecture | YOLOv8-nano (3.0 M parameters), 2 classes: `0 = phone`, `1 = camera` |
| Input | 480 x 480 letterboxed RGB, float32 0..1 (batch 1), static ONNX shape |
| Output | `[1, 6, 4725]` (cx, cy, w, h, 2 class scores); decoded and NMS'd by the C# engine |
| File | `webcam-detector-fine-tuned.onnx`, 12.7 MB, SHA-256 `183c7bbbd4920ce6c0acfba3360a2aed8d439b87feba5186d9841a503a0dfb11` (the hash the agent should pin) |
| Base weights | official `yolov8n.pt` (COCO). License: Ultralytics AGPL-3.0 (commercial use needs an Enterprise license) |

## Training data
Open Images V7 subset downloaded with FiftyOne (classes `Mobile phone` -> 0, `Camera` -> 1): **1,745 images**,
re-split with seed 42, near-duplicates kept together.

| Split | Images | Phone boxes | Camera boxes |
|---|---|---|---|
| train | 1,396 | 1,085 | 940 |
| val | 175 | 115 | 136 |
| test | 174 | 106 | 135 |

Annotations CC BY 4.0; images listed as CC BY 2.0 (not guaranteed per image; see `downloads/openimages/SOURCE.txt`).
Box sizes: most boxes are large (about 61% of train boxes cover more than 10% of the image; about 7% are under 1%).
No images without a phone or camera were used.

## Training
CPU only (Intel i5-8365U), `python train.py --data work\dataset\data.yaml --imgsz 480 --epochs 30 --batch 8 --workers 2 --patience 8 --name full-480`.
30 epochs in 3.58 h; Ultralytics defaults otherwise (AdamW chosen automatically, mosaic on until the last 10 epochs, flip and HSV augmentation).
`best.pt` was selected on the validation split.

## Accuracy (Ultralytics evaluation at 480, conf 0.001 for mAP)
| Split | Class | Precision | Recall | mAP50 | mAP50-95 |
|---|---|---|---|---|---|
| **test** (174 images, never used for selection) | all | 0.825 | 0.720 | **0.807** | 0.624 |
| | phone | 0.822 | 0.774 | 0.861 | 0.703 |
| | camera | 0.829 | 0.667 | 0.752 | 0.545 |
| val (used to pick the best epoch) | all | 0.833 | 0.758 | 0.844 | 0.664 |

For comparison, the 3-epoch pilot scored mAP50 0.508 on the same test split.

## Runtime (measured, C# engine, ONNX Runtime CPU, 2 threads, Intel i5-8365U, Windows, Release build)
`WebcamDetectionEngine.Detect` on a 640x480 synthetic frame, 100 iterations after 10 warm-up:

| | |
|---|---|
| Latency | mean 69.6 ms, p50 64.9 ms, p95 92.8 ms, max 163.8 ms |
| Throughput | 14.4 FPS (capture runs at 2-5 FPS) |
| Memory | +90 MB working set above baseline, 116 MB peak |
| Model load | 0.5 s |

The frame was random noise: latency and memory are meaningful, detection counts are not. For reference, the earlier
pretrained model at 640 measured 153 ms mean on the same machine.

**Parity:** on one real phone photo (577x1280) the C# engine and the Python reference returned the same detection
(`PARITY PASS`; phone 0.785). One photo is a weak sample; the C# preprocessing is also cross-checked against the
Python reference on a patterned frame in the unit tests.

## Example output (one real photo, the back of a phone held in a hand)
```json
{ "class_name": "phone", "confidence": 0.785, "bounding_box": { "x": 38.0, "y": 222.8, "width": 510.6, "height": 1013.5 },
  "timestamp": "<frame capture time, UTC>", "model_name": "webcam-detector-fine-tuned" }
```

## Real-webcam evaluation, round 1 (author's own photos, laptop webcam, one session)
98 photos, conf >= 0.30, counted per image with `try_images.py` (86 with a phone, 12 with no phone or camera):

| | Result |
|---|---|
| Phone photos where the **phone class** fired | 40 / 86 (47%) |
| Phone photos where **any** phone/camera detection fired (what enforcement acts on) | 47 / 86 (55%) |
| Empty-desk photos with **no** detection | 4 / 12 (8 false alarms) |

Per phone (any detection): iPhone 11/12, black Pixel 6/6, Samsung 12/15, Samsung blue case 3/4, pink Pixel 9/20,
black phone with large camera island 5/15, teal 1/10, floral case 0/4. All 6 photos of a TV remote were false alarms
(phone 0.36-0.87, highest when held in a hand); two photos of a book at distance fired phone 0.42. The camera class mostly
fired on the camera module of phones seen from the back (which is a capture device, so it still counts as a detection).

Reading: the model does far worse on real webcam views than on Open Images (mAP50 0.807). Likely causes: Open Images phones
are mostly screen-facing or well-framed, so coloured/cased phone backs and small/far phones are under-represented, and the
model never saw look-alike negatives such as remotes. A confidence threshold cannot fix this (false alarms score high, many
misses score nothing). Caveats: one person, one webcam, 8 phones, near-duplicate shots per phone; not a representative sample.

## Known limitations
- **Domain gap.** Open Images photos are mostly close-up, well-lit, large objects; a webcam sees small, angled,
  distant, glare-affected ones. Expect lower recall on small or far phones than the table above.
- **Camera class is weaker** (recall 0.67): about one in three annotated cameras is missed on the test split.
- **No negatives in training.** Books, remotes, tablets, calculators, wallets and similar rectangles may trigger
  false detections. The agent's confirmation window (2 of 3 frames) and box-size filters reduce, but do not remove, this.
- **Real-webcam performance is currently weak** (section above). Planned fix: add own labelled webcam photos and hard negatives, retrain, re-test on held-out phones.
- One detection never means enforcement: confirmation and policy decisions belong to the layers above the detector.
- Scene-level privacy: the model sees whatever the webcam sees (including people). Frames stay in memory and are never saved or sent.

## Reproduce
```powershell
python fetch_openimages.py --out downloads\openimages --train 1500 --val 300
python -m wcd.dataset organize downloads\openimages work\oiv7 --prefix oiv7
python -m wcd.dataset remap    work\oiv7 work\oiv7-remapped --class-map class_maps\openimages.yaml
python -m wcd.dataset validate work\oiv7-remapped
python -m wcd.dataset split    work\oiv7-remapped work\dataset --seed 42
python train.py --data work\dataset\data.yaml --imgsz 480 --epochs 30 --batch 8 --workers 2 --patience 8 --name full-480
python export_onnx.py --weights runs\full-480\weights\best.pt --status fine-tuned --imgsz 480 --out-dir export-ft
```
