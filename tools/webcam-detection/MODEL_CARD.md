# Model card: Aegis-DLP phone/camera detector (`webcam-detector-fine-tuned`, round 3 = "ft3")

**Status: fine-tuned, provisional.** Usable for the 29 Dec 2026 demo at confidence **0.25** under the conditions in
"For the demo". Tested on photos from one laptop webcam plus some friends' cameras; **not validated for unattended enforcement.**
A live rehearsal with the capture module is still to be done.

## What it is
| | |
|---|---|
| Architecture | YOLOv8-nano (3.0 M parameters), 2 classes: `0 = phone`, `1 = camera` |
| Input | 480 x 480 letterboxed RGB, float32 0..1 (batch 1), static ONNX shape |
| Output | `[1, 6, 4725]` (cx, cy, w, h, 2 class scores); decoded and NMS'd by the C# engine |
| File | `webcam-detector-fine-tuned.onnx`, 12.7 MB, SHA-256 `5c8f4510243b7afd42f76313f3fffb91dfb1ab2d2f684e3b734fc5436724142c` (the hash the agent should pin) |
| Weights | epoch-7 checkpoint (`last.pt`) of run `ft3-480`, not the epoch-1 `best.pt` (see Training) |
| Base | official `yolov8n.pt` (COCO) -> round 1 (`full-480`, Open Images) -> round 3 (this model). License: Ultralytics AGPL-3.0 (commercial use needs an Enterprise license) |
| Recommended setting | `ConfidenceThreshold` **0.25** (0.30 if false alarms appear live), stabilizer defaults (2 hits in 3 frames, 5 s cooldown) |

**The score scale differs from the earlier model (ft2, cutoff 0.60). At 0.60 this model finds only 5 of 23 test phones.**

## Training data (`dataset4`)
- **Open Images V7 positives:** 1,745 photos with a `Mobile phone` (class 0) or `Camera` (class 1) box, downloaded on 2026-11-28 with FiftyOne (`fetch_openimages.py`; up to 1,500 train and 300 validation images requested), re-split with seed 42.
- **Open Images V7 negatives (round 2):** 300 photos with no phone or camera, downloaded on 2026-12-04 via FiftyOne (`fetch_openimages_negatives.py --count 300`, drawn from the Open Images test split, the script's default). Each shows at least one look-alike object (Remote control, Book, Tablet computer, Computer mouse, Calculator, Computer keyboard); photos with a `Mobile phone` or `Camera` box were excluded and the look-alike boxes were dropped, so each image has an empty label file. After the split: 232 train, 31 validation, 37 test (counted in `dataset4`). Open Images annotation is not exhaustive, so a few negatives may contain an unboxed phone.
- **Own webcam photos** (laptop webcam, 1280x720), train split only: 90 photos from earlier rounds and 93 new ones (59 with a phone, 34
  with no phone), each repeated 3 times (549 training images). One box per phone photo, drawn by hand; empty photos have an empty label file.
- Totals: train 2,185 images (427 with no object; 1,406 phone boxes, 992 camera boxes), val 205, test 204 (val and test are Open Images only).
- Own photos contain people and are kept local; they are not in git. Faces were left out of the training set.
- **License (read on the Open Images V7 description page, 12 Dec 2026):** annotations are licensed by Google LLC under CC BY 4.0; images are listed as CC BY 2.0, and Google states it makes no representations or warranties about the license status of each image and that users should verify each image. The license of each individual training image was **not** checked by the author.
- Citation requested by the dataset authors: Kuznetsova et al., "The Open Images Dataset V4: Unified image classification, object detection, and visual relationship detection at scale", IJCV 2020.

## Training
CPU only (Intel i5-8365U): `python train.py --data work\dataset4\data.yaml --model runs\full-480\weights\best.pt --imgsz 480 --epochs 15 --batch 8 --workers 2 --patience 6 --name ft3-480`.
Same recipe as round 2 (ft2) but on the larger dataset: AdamW (automatic learning rate), no frozen layers, default augmentation.
Training stopped at epoch 7 of 15 (1.8 h) because the Open Images validation score did not improve over epoch 1 for 6 epochs.
**The shipped file is the epoch-7 checkpoint.** Epoch 1 had the best Open Images validation score (mAP50 0.820) but did much worse on the
webcam test photos (65% of phones found at the 10% false-alarm limit, against 87% for epoch 7), so the checkpoint was chosen on the webcam photos.
Validation at epoch 7: mAP50 0.835, mAP50-95 0.619, precision 0.78, recall 0.78. The Open Images **test** split was not measured for
the shipped file (the epoch-1 checkpoint scored mAP50 0.805). Earlier rounds showed that Open Images scores do not predict webcam performance, so they are not the headline here.

## Evaluation on own webcam photos (never used for training)
Photos are named by content (`phone_*` = a phone is in view, `empty_*` = none) and scored per image with `sweep_threshold.py`:
an image counts as detected if any phone/camera detection reaches the confidence.

Test sets: **v3 main** (45 photos, 1280x720 own webcam): 23 phone photos of 5 handsets that are not in training, 22 photos of 7 non-phone objects
(bottle, lotion bottle, notebook, picture frame, candy tin, pencil case, herb jar). **v3 stress-far:** 8 photos of very small or far phones.
**v2 main:** 43 phone photos of 13 phones (27 from the own webcam, 16 from friends' cameras) and 23 object photos. **v2 front** (21 phone fronts),
**v2 static** (18 desk look-alikes) and **v2 boxes** (13 boxes) hold one kind of photo each.

| Set | ft3 @0.25 | previous model ft2 @0.60 |
|---|---|---|
| v3 main: phones found | 20/23 (87%) | 17/23 (74%) |
| v3 main: false alarms | 1/22 (candy tin) | 4/22 |
| v2 main, own webcam: phones found | 18/27 (67%) | 17/27 (63%) |
| v2 main, friends' cameras: phones found | 15/16 | 16/16 |
| v2 main: false alarms | 1/23 (bottle) | 1/23 |
| v2 front: phones found | 20/21 | 18/21 |
| v2 static: false alarms | 3/18 | 3/18 |
| v2 boxes: false alarms | 1/13 | 3/13 |
| v3 stress-far: phones found | 1/8 | 0/8 |

At the 10% false-alarm limit on v3 main: ft2 finds 7/23 (cutoff 0.80), the epoch-1 checkpoint 15/23 (0.50), **this model 20/23 (0.25)**.
Summed over the five main sets (87 phone photos, 76 empty photos), at similar false-alarm rates: about 8% (6/76) ft3 at 0.25 finds 73/87 (84%) vs ft2 at 0.70 61/87 (70%);
about 14% (11/76) ft3 at 0.20 finds 76/87 (87%) vs ft2 at 0.60 68/87 (78%).

On the older v2 main set ft2 is as good or slightly better at its own best cutoff (ft2 40/43 at 0.40 with 2/23 false alarms; ft3 37/43 at 0.15 with 2/23).
So ft3 is better on look-alike boxes and on the newest photos, not better everywhere.

History on v2 main at about 9% false alarms: pretrained COCO 51% of phones found, round 1 58%, round 2 (ft2) 93%, round 3 (ft3) 86%.
A COCO-80 fine-tune (phone only) found 53% at 0.60 on this set and 57% at 0.50 on v3 main with 23% false alarms, so it was not used.

**How far to trust these numbers:** the test sets are small (v3 has 23 phone photos of 5 handsets; one false alarm is 4.5%), so differences of a few photos are noise.
Cutoffs were chosen on these same sets, so every figure is somewhat optimistic. v3 photos share locations (corridors, windows) with the new training photos.
v2 was used to pick ft2 over earlier models, which favours ft2 there. Handset identity is taken from file names.

## Runtime (measured, C# engine, ONNX Runtime CPU, 2 threads, i5-8365U, Windows, Release build)
| | |
|---|---|
| Real 1280x720 webcam frame, 5 iterations | mean 66.5 ms, p50 65.4 ms, p95 81.6 ms (about 15 FPS) |
| Synthetic frame, 100 iterations | ft3 mean 58.4 ms, p95 71.1 ms; ft2 mean 61.1 ms, p95 76.5 ms |
| Memory | about 77 MB above baseline, 105 MB peak |
| Model load | 0.35 s |

Capture runs at 2 to 5 FPS, so there is headroom. The first timing (115 ms) was taken with other programs open and is not representative.

**Parity:** on one real 1280x720 webcam frame the C# engine and the Python reference returned the same detection (`PARITY PASS`, run twice).
One frame is a weak sample; the C# preprocessing is also cross-checked against the Python reference in the unit tests.

## Example output (one real test photo, back of a phone held in a hand)
```json
{ "class_name": "phone", "confidence": 0.488, "bounding_box": { "x": 604.4, "y": 71.7, "width": 328.0, "height": 438.4 },
  "timestamp": "<frame capture time, UTC>", "model_name": "webcam-detector-fine-tuned" }
```

## Known limitations
- **Tiny or far phones are not detected** (1 of 8 in stress-far, phones about 10 to 25 px wide). Hold the phone close.
- **Look-alikes still trigger it:** hard drives (2 of 3 at 0.25), a gamepad (1 of 4), one candy tin, one bottle. Tablets trigger it too (they have cameras).
- **Some phones are missed:** OnePlus 2/5, gold-brown phone 5/8, red phone 1/2 in the tests above.
- **Mostly trained on one laptop webcam.** Friends' phones shot with other cameras were easy in testing, but a different webcam or lighting is untested.
- **The `camera` class was trained on Open Images only and was never tested on real cameras** (no real-camera test photos exist).
- A lower cutoff means more false alarms (v3 main: 1/22 at 0.25, 3/22 at 0.20). The cutoff and the stabilizer (2 of 3 frames) should be tuned in the live rehearsal.
- One detection never means enforcement: confirmation and policy decisions belong to the layers above the detector.
- Scene-level privacy: the model sees whatever the webcam sees (including people). Frames stay in memory and are never saved or sent.

## For the demo
Back of the phone toward the webcam, 30 to 60 cm away, held steady for about 3 seconds, in good light.
Keep boxes, hard drives, glasses cases, tablets and remotes out of the webcam's view. Keep the previous model (ft2, cutoff 0.60) as the fallback.

## Reproduce
```powershell
# round 1 (Open Images) -> runs\full-480
python fetch_openimages.py --out downloads\openimages --train 1500 --val 300
python -m wcd.dataset organize downloads\openimages work\oiv7 --prefix oiv7
python -m wcd.dataset remap    work\oiv7 work\oiv7-remapped --class-map class_maps\openimages.yaml
python -m wcd.dataset validate work\oiv7-remapped
python -m wcd.dataset split    work\oiv7-remapped work\dataset --seed 42
python train.py --data work\dataset\data.yaml --imgsz 480 --epochs 30 --batch 8 --workers 2 --patience 8 --name full-480
# round 3: dataset2 (round-2 data, see DATASETS.md) + new own photos x3 (labelled with label_boxes.py)
Copy-Item work\dataset2 work\dataset4 -Recurse
python -m wcd.dataset merge work\own-batch7-split work\dataset4 --split train --repeat 3
python -m wcd.dataset validate work\dataset4
python train.py --data work\dataset4\data.yaml --model runs\full-480\weights\best.pt --imgsz 480 --epochs 15 --batch 8 --workers 2 --patience 6 --name ft3-480
python export_onnx.py --weights runs\ft3-480\weights\last.pt --status fine-tuned --imgsz 480 --out-dir export-ft3-last
python sweep_threshold.py --folder G:\final-test-v3\main --model export-ft3-last\webcam-detector-fine-tuned.onnx --at 0.25
```