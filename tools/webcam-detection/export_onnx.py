"""Export YOLOv8 weights to ONNX (batch 1, static shape) and write a manifest.

The manifest carries the SHA-256 the agent pins (same pattern as
EmailModelManifest) and the output-index -> class mapping the C# engine uses:
  pretrained (COCO)  : {"67": "phone"}              (no camera class)
  fine-tuned         : {"0": "phone", "1": "camera"}
"""
import argparse
import hashlib
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from wcd.common import CLASSES

OUTPUT_MAPS = {"pretrained": {"67": "phone"},
               "fine-tuned": {str(i): n for i, n in enumerate(CLASSES)}}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--weights", required=True)
    ap.add_argument("--status", choices=sorted(OUTPUT_MAPS), required=True,
                    help="say honestly what these weights are")
    ap.add_argument("--imgsz", type=int, default=640)
    ap.add_argument("--opset", type=int, default=12)
    ap.add_argument("--out-dir", default="export")
    a = ap.parse_args()

    from ultralytics import YOLO
    import onnxruntime as ort
    import ultralytics

    model = YOLO(a.weights)
    if a.status == "fine-tuned" and [model.names[i] for i in sorted(model.names)] != CLASSES:
        sys.exit(f"weights classes {model.names} != {CLASSES}; not a fine-tuned phone/camera model")
    exported = Path(model.export(format="onnx", imgsz=a.imgsz, opset=a.opset,
                                 simplify=True, dynamic=False, half=False, batch=1))
    out_dir = Path(a.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / f"webcam-detector-{a.status}.onnx"
    shutil.copy2(exported, target)

    sess = ort.InferenceSession(str(target), providers=["CPUExecutionProvider"])
    inp, outp = sess.get_inputs()[0], sess.get_outputs()[0]
    sha = hashlib.sha256(target.read_bytes()).hexdigest()
    manifest = {
        "file": target.name, "sha256": sha, "size_bytes": target.stat().st_size,
        "status": a.status, "source_weights": Path(a.weights).name,
        "imgsz": a.imgsz, "opset": a.opset,
        "input": {"name": inp.name, "shape": inp.shape, "layout": "NCHW, RGB, float32 0..1, letterbox pad 114"},
        "output": {"name": outp.name, "shape": outp.shape, "layout": "(1, 4+num_classes, N) cx,cy,w,h,scores"},
        "output_class_map": OUTPUT_MAPS[a.status],
        "ultralytics_version": ultralytics.__version__, "onnxruntime_version": ort.__version__,
        "license_note": "Ultralytics YOLOv8 weights/code are AGPL-3.0 unless an Enterprise license is held.",
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    (out_dir / "model-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(json.dumps(manifest, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
