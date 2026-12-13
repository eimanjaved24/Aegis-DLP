# tools/webcam-detection: offline tooling for the phone/camera detector

Developer-machine tooling only. The endpoint agent receives just the exported
`.onnx` file (hash-pinned) and never runs Python.

Class order (fixed, matches `docs/webcam-privacy-contract.md`): `0 = phone`, `1 = camera`.

## Deployment architecture
```
capture module (C#)  ->  BGR24 frames  ->  WebcamDetectionEngine.Detect  ->  DetectionStabilizer  ->  enforcement / blackout overlay
                                           (webcam-privacy/Detection,        (2 hits in 3 frames,
                                            ONNX Runtime, CPU)                5 s cooldown)
```
- The detector is a C# library (`webcam-privacy/Detection`, kept outside `agent/` because `EndpointDlp.Agent.csproj` globs `**/*.cs`).
  Python in this folder is offline tooling only: data preparation, training, export and testing.
- The model is a drop-in file pair: `webcam-detector-fine-tuned.onnx` + `model-manifest.json`. The engine loads it only if its SHA-256
  matches the pinned hash, and reads the class map from the manifest. A retrained model means a new file, a new hash to pin and,
  because score scales differ between models, a new confidence cutoff (the hand-off note for each model states both).
- Frames stay in memory. The detector has no network access, no disk writes and no logging (checked by code search). It returns class,
  confidence, box in pixels, timestamp and model name; confirmation and enforcement belong to the layers above it.
- Input contract: BGR24 frames from the capture module, see `docs/webcam-privacy-contract.md`.

## Honest status
| Item | State |
|---|---|
| Dataset pipeline (organize/remap/validate/split/stats/merge) | implemented, unit-tested, **run** on 1,745 Open Images photos, 300 Open Images negatives and own webcam photos |
| NumPy reference pre/post-processing | implemented, unit-tested; cross-checked against the C# engine (PARITY PASS on one real frame for the current model) |
| `fetch_openimages.py`, `train.py`, `export_onnx.py`, `benchmark.py`, `sweep_threshold.py` | **run** (see MODEL_CARD.md for measured results) |
| Model | **fine-tuned**, round 3 (YOLOv8n, 480, from round-1 weights, own photos x3): confidence cutoff **0.25** |
| Real-webcam evaluation | own held-out photos (v2 and v3 sets): current model finds 20/23 test phones with 1/22 false alarms on the newest set; tiny or far phones and hard drives are still weak, camera class untested on real cameras. Live rehearsal with the capture module not done yet. See MODEL_CARD.md |

## Setup (Windows, CPU only, Python 3.11)
```powershell
cd tools\webcam-detection
python -m venv .venv ; .\.venv\Scripts\Activate.ps1
pip install pyyaml pillow numpy pytest
python -m pytest            # dataset + reference tests, no GPU/data needed
# for training/export/benchmark:
pip install torch torchvision --index-url https://download.pytorch.org/whl/cpu
pip install ultralytics onnx onnxruntime psutil
```

## Typical flow
1. Data: see `DATASETS.md`.
2. Train (CPU, expect hours; start small):
   `python train.py --data work\dataset\data.yaml --imgsz 480 --epochs 20 --batch 8 --fraction 0.3`
3. Export: `python export_onnx.py --weights runs\phone-camera\weights\best.pt --status fine-tuned --imgsz 480`
4. Benchmark on real frames: `python benchmark.py --model export\webcam-detector-fine-tuned.onnx --images path\to\real\frames`

Pretrained-only phase (no training):
```powershell
python -c "from ultralytics import YOLO; YOLO('yolov8n.pt')"   # downloads official weights
python export_onnx.py --weights yolov8n.pt --status pretrained --imgsz 640
```
`model-manifest.json` records `status` and `output_class_map` (pretrained:
`{"67":"phone"}`; fine-tuned: `{"0":"phone","1":"camera"}`) so the C# engine
never has to guess what the model outputs.

## Parity check against the C# engine (needs one real photo)
```powershell
python dump_frame_reference.py --image C:\path\phone.jpg --model export\webcam-detector-pretrained.onnx
# prints the exact --raw/--width/--height/--expect arguments to use:
dotnet run -c Release --project ..\..\webcam-privacy\Detection.Benchmark -- --model export\webcam-detector-pretrained.onnx --raw parity\phone.bgr --width W --height H --expect parity\phone.json --iterations 5 --warmup 1
```
`PARITY PASS` means the C# engine returns the same detections as this Python reference for that frame. Use `--conf` on
`dump_frame_reference.py` to match the cutoff you plan to deploy. `parity*/` stays out of git.

## COCO-80 fine-tune (keeps look-alike classes competing with "cell phone")
Why: on real webcam photos the plain COCO model with `--compete` had far fewer false alarms than our 2-class fine-tunes,
because remote/book/keyboard stay real classes. This flow keeps the full 80-class head, teaches it phone backs from your
photos, and keeps look-alikes labelled. Only `phone` is reported (manifest class map `{"67":"phone"}`); there is no camera class.
It was tried and not chosen: it found fewer phones than the 2-class models at similar false-alarm rates (see MODEL_CARD.md).
```powershell
# 1. phones -> COCO id 67 (your photos + Open Images phones; camera boxes are dropped)
python -m wcd.dataset remap work\own-labeled work\own-coco --class-map class_maps\own_to_coco.yaml
python -m wcd.dataset remap work\oiv7-remapped work\oi-pos-coco --class-map class_maps\openimages_to_coco.yaml
# 2. look-alikes WITH labels (remote, book, keyboard, mouse, laptop) from Open Images
python fetch_openimages_negatives.py --out downloads\oi-lookalikes --count 400 --keep-lookalike-labels
python -m wcd.dataset organize downloads\oi-lookalikes work\oi-look-raw --prefix look
python -m wcd.dataset remap work\oi-look-raw work\oi-look-coco --class-map class_maps\oi_lookalikes_to_coco.yaml
# 3. combine the Open Images parts, split, add your photos (hold out whole phones/objects for an honest test)
python -m wcd.dataset organize work\oi-pos-coco work\oi-all-coco --prefix pos
python -m wcd.dataset organize work\oi-look-coco work\oi-all-coco --prefix look
python -m wcd.dataset split work\oi-all-coco work\dataset3 --seed 42 --names coco80
python -m wcd.dataset split work\own-coco work\own-coco-split --ratios 0.7 0 0.3 --group-regex "^(?:phone|empty)_([A-Za-z0-9]+)_" --hold-out teal iphone remote powerstrip
python -m wcd.dataset merge work\own-coco-split work\dataset3 --split train --repeat 3
python -m wcd.dataset validate work\dataset3 --n-classes 80
python -m wcd.dataset stats work\dataset3 --names coco80
# 4. train from the official COCO weights, backbone frozen
python train.py --data work\dataset3\data.yaml --names coco80 --model yolov8n.pt --imgsz 480 --epochs 15 --freeze 10 --batch 8 --workers 2 --patience 6 --name coco-ft
# 5. export and compare with the COCO baseline on the SAME held-out photos
python export_onnx.py --weights runs\coco-ft\weights\best.pt --status fine-tuned --coco80 --imgsz 480 --out-dir export-coco-ft
python sweep_threshold.py --folder work\own-coco-split\images\test --model export-coco-ft\webcam-detector-fine-tuned.onnx --compete
```
Baseline to beat on the 36 held-out photos (COCO pretrained, compete, conf 0.30): 12/22 phones found, 1/14 false alarms.
Optional: label your remote/book photos too (`python label_boxes.py --folder <those photos> --out work\own-lookalikes --classes remote book`,
keys 1/2) and map them with `class_maps\own_lookalikes_to_coco.yaml`, so your own look-alikes keep their classes.

## Threshold sweep (recall vs false alarms)
```powershell
python sweep_threshold.py --folder G:\final-test-v3\main --model export-ft3-last\webcam-detector-fine-tuned.onnx --at 0.25
python sweep_threshold.py --folder work\own-labeled\images --model export\webcam-detector-pretrained.onnx --compete
```
Prints, per confidence threshold, how many phone photos are detected and how many empty photos raise a false alarm.
With `--at <conf>` it also prints the result per phone, per object and per image size (different sizes = different cameras).
A folder may hold only phone photos or only empty photos (the other column then shows n/a). Photos are named `phone_*` / `empty_*`.
Pick a cutoff on one set and check it on another: a cutoff chosen on a test set makes that set's score optimistic.

## Try your own webcam photos
Put photos in a local folder and name them by what they should contain (`phone_1.jpg`, `camera_2.jpg`,
`both_3.jpg`, `empty_4.jpg` for desks with books/remotes/tablets and no phone or camera):
```powershell
python try_images.py --folder G:\webcam-tests --model export-ft\webcam-detector-fine-tuned.onnx --conf 0.30
```
It prints per-image detections plus image-level hit and false-alarm counts, and saves annotated copies to `annotated\`
(local only; photos may show people).

## Improve the model with your own photos + hard negatives
```powershell
# 1. label your phone photos (draw a box around each phone; press e for photos with no phone/camera)
python label_boxes.py --folder G:\webcam-tests --out work\own-labeled
# 2. look-alike negatives (remotes, books, tablets, mice...) from Open Images
python fetch_openimages_negatives.py --out downloads\oi-negatives --count 300
python -m wcd.dataset organize downloads\oi-negatives work\oi-neg-raw --prefix neg
python -m wcd.dataset remap    work\oi-neg-raw work\oi-neg --class-map class_maps\openimages.yaml
# 3. rebuild the Open Images dataset with the negatives
python -m wcd.dataset organize work\oiv7-remapped work\oi-all --prefix pos
python -m wcd.dataset organize work\oi-neg work\oi-all --prefix neg
python -m wcd.dataset split work\oi-all work\dataset2 --seed 42
# 4. own photos: hold out WHOLE phone models for an honest test, add the rest to training
python -m wcd.dataset split work\own-labeled work\own-split --ratios 0.7 0 0.3 --seed 7 --group-regex "^(?:phone|empty)_([A-Za-z0-9]+)_"
python -m wcd.dataset merge work\own-split work\dataset2 --split train
python -m wcd.dataset stats work\dataset2
# 5. continue training from the current best weights
python train.py --data work\dataset2\data.yaml --model runs\full-480\weights\best.pt --imgsz 480 --epochs 15 --batch 8 --workers 2 --patience 6 --name ft2-480
# 6. export and test on the held-out own photos
python export_onnx.py --weights runs\ft2-480\weights\best.pt --status fine-tuned --imgsz 480 --out-dir export-ft2
python try_images.py --folder work\own-split\images\test --model export-ft2\webcam-detector-fine-tuned.onnx
```

## Round 3 (current model)
New own photos (phones and look-alikes) were labelled into a separate folder, a copy of `dataset2` was extended with them, and training
restarted from the same round-1 weights. Test photos are kept in separate folders and never merged.
```powershell
python label_boxes.py --folder G:\webcam-tests2 --out work\own-labeled-batch7     # writes images\ and labels\ subfolders
# put them in work\own-batch7-split\images\train and labels\train, then:
Copy-Item work\dataset2 work\dataset4 -Recurse
python -m wcd.dataset merge work\own-batch7-split work\dataset4 --split train --repeat 3
python -m wcd.dataset validate work\dataset4
python train.py --data work\dataset4\data.yaml --model runs\full-480\weights\best.pt --imgsz 480 --epochs 15 --batch 8 --workers 2 --patience 6 --name ft3-480
```
Early stopping picks `best.pt` by the Open Images validation score, which stopped at epoch 1 here. The webcam test photos preferred the
last epoch, so `last.pt` was exported (`export_onnx.py --weights runs\ft3-480\weights\last.pt --status fine-tuned --imgsz 480 --out-dir export-ft3-last`).
Compare checkpoints and cutoffs on photos the model never trained on, not on the Open Images score.

## Privacy
No script uploads or transmits images. Real webcam test frames stay local and
out of git (add `work/`, `runs/`, `export/`, `downloads/` to `.gitignore`).

## License note
Ultralytics YOLOv8 code and weights are AGPL-3.0 (commercial use needs an
Enterprise license). Fine for the FYP; state it in the project docs.