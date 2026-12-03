# tools/webcam-detection: offline tooling for the phone/camera detector

Developer-machine tooling only. The endpoint agent receives just the exported
`.onnx` file (hash-pinned) and never runs Python.

Class order (fixed, matches `docs/webcam-privacy-contract.md`): `0 = phone`, `1 = camera`.

## Honest status
| Item | State |
|---|---|
| Dataset pipeline (organize/remap/validate/split/stats) | implemented, unit-tested, **run** on 1,745 Open Images photos |
| NumPy reference pre/post-processing | implemented, unit-tested; cross-checked against the C# engine |
| `fetch_openimages.py`, `train.py`, `export_onnx.py`, `benchmark.py` | **run** (see MODEL_CARD.md for measured results) |
| Model | **fine-tuned** (YOLOv8n, 480, 30 epochs): test mAP50 0.807 on Open Images only |
| Real-webcam evaluation | done once on 98 own photos: **weak** (phone found 47%, remotes false-alarm), see MODEL_CARD.md |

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
`PARITY PASS` means the C# engine returns the same detections as this Python reference for that frame.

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

## Privacy
No script uploads or transmits images. Real webcam test frames stay local and
out of git (add `work/`, `runs/`, `export/`, `downloads/` to `.gitignore`).

## License note
Ultralytics YOLOv8 code and weights are AGPL-3.0 (commercial use needs an
Enterprise license). Fine for the FYP; state it in the project docs.
