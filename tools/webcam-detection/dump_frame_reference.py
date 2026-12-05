"""Run the Python reference on ONE image and dump what the C# engine must reproduce.

Writes <out-dir>/<stem>.bgr (raw BGR24, row-major - the exact bytes handed to the C# engine)
and <out-dir>/<stem>.json (width, height, reference detections). Then compare:

  python dump_frame_reference.py --image phone.jpg --model export\\webcam-detector-pretrained.onnx
  dotnet run -c Release --project ..\\..\\webcam-privacy\\Detection.Benchmark -- ^
      --model export\\webcam-detector-pretrained.onnx --raw parity\\phone.bgr --width W --height H ^
      --expect parity\\phone.json --iterations 5 --warmup 1

The photo never leaves your machine; keep it out of git (parity/ is in .gitignore).
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
from PIL import Image

from wcd import reference as ref

MIN_AREA, MAX_AREA = 0.0005, 0.95  # must equal the C# DetectionOptions defaults


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--out-dir", default="parity")
    ap.add_argument("--conf", type=float, default=0.30)
    ap.add_argument("--iou", type=float, default=0.45)
    ap.add_argument("--no-compete", action="store_true", help="score only the wanted classes (the C# engine default is to let all classes compete)")
    ap.add_argument("--max-side", type=int, default=1280, help="downscale so the long side is at most this (0 = keep)")
    a = ap.parse_args()

    import onnxruntime as ort

    img = Image.open(a.image).convert("RGB")
    if a.max_side and max(img.size) > a.max_side:
        k = a.max_side / max(img.size)
        img = img.resize((round(img.width * k), round(img.height * k)), Image.LANCZOS)
    bgr = np.ascontiguousarray(np.asarray(img)[:, :, ::-1])
    h, w = bgr.shape[:2]

    mpath = Path(a.model)
    manifest = json.loads(mpath.with_name("model-manifest.json").read_text())
    class_map = {int(k): v for k, v in manifest["output_class_map"].items()}
    size = manifest["imgsz"]

    sess = ort.InferenceSession(str(mpath), providers=["CPUExecutionProvider"])
    x, r, pad = ref.preprocess(bgr, size)
    out = sess.run(None, {sess.get_inputs()[0].name: x})[0]
    dets = ref.decode(out, a.conf, a.iou, r, pad, (h, w), class_ids=set(class_map), compete=not a.no_compete)
    kept = []
    for d in dets:
        x1, y1, x2, y2 = d["box"]
        if not (MIN_AREA <= (x2 - x1) * (y2 - y1) / (w * h) <= MAX_AREA):
            continue
        kept.append({"class_name": class_map[d["class_id"]], "confidence": round(d["confidence"], 5),
                     "box": [round(v, 2) for v in d["box"]]})

    out_dir = Path(a.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stem = Path(a.image).stem
    (out_dir / f"{stem}.bgr").write_bytes(bgr.tobytes())
    (out_dir / f"{stem}.json").write_text(json.dumps({"width": w, "height": h, "detections": kept}, indent=2))
    print(f"frame {w}x{h} -> {out_dir / (stem + '.bgr')}")
    print(f"reference found {len(kept)} detection(s):")
    for d in kept:
        print("  ", d["class_name"], d["confidence"], d["box"])
    print(f"\nC# side:  --raw {out_dir / (stem + '.bgr')} --width {w} --height {h} --expect {out_dir / (stem + '.json')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
