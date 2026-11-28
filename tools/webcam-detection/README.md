# tools/webcam-detection: offline tooling for the phone/camera detector

Developer-machine tooling only. The endpoint agent receives just the exported
`.onnx` file (hash-pinned) and never runs Python.

Class order (fixed, matches `docs/webcam-privacy-contract.md`): `0 = phone`, `1 = camera`.

## Honest status
| Item | State |
|---|---|
| Dataset pipeline (organize/remap/validate/split/stats) | implemented, unit-tested |
| NumPy reference pre/post-processing | implemented, unit-tested; preprocessing cross-checked against the C# engine |
| `export_onnx.py` | **run** on the official pretrained YOLOv8n (opset 12, 640) |
| `benchmark.py` | **run** on the author's i5-8365U with random frames (latency only) |
| `train.py`, `fetch_openimages.py` | written, **not run yet** (need FiftyOne/data; first training still to do) |
| `dump_frame_reference.py` | written; tested only against a dummy model |
| Model | **pretrained only** (COCO `cell phone`; no camera class). Not fine-tuned. |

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

## Privacy
No script uploads or transmits images. Real webcam test frames stay local and
out of git (add `work/`, `runs/`, `export/`, `downloads/` to `.gitignore`).

## License note
Ultralytics YOLOv8 code and weights are AGPL-3.0 (commercial use needs an
Enterprise license). Fine for the FYP; state it in the project docs.
