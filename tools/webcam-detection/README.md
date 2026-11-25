# tools/webcam-detection: offline tooling for the phone/camera detector

Developer-machine tooling only. The endpoint agent receives just the exported
`.onnx` file (hash-pinned) and never runs Python.

Class order (fixed, matches `docs/webcam-privacy-contract.md`): `0 = phone`, `1 = camera`.

## Honest status
| Item | State |
|---|---|
| Dataset pipeline (organize/remap/validate/split/stats) | implemented, unit-tested |
| NumPy reference pre/post-processing | implemented, unit-tested |
| `train.py`, `export_onnx.py` | written, **not yet run** (need ultralytics + data) |
| `benchmark.py` | smoke-tested on a dummy model only; **no real benchmark numbers exist yet** |
| Model | **none yet.** Phase 1 uses official pretrained YOLOv8n (COCO `cell phone` only); `camera` needs fine-tuning. |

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

## Privacy
No script uploads or transmits images. Real webcam test frames stay local and
out of git (add `work/`, `runs/`, `export/`, `downloads/` to `.gitignore`).

## License note
Ultralytics YOLOv8 code and weights are AGPL-3.0 (commercial use needs an
Enterprise license). Fine for the FYP; state it in the project docs.
