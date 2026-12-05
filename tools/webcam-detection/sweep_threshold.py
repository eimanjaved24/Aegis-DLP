"""Image-level recall vs false-alarm trade-off across confidence thresholds, from ONE pass over a folder.

Name photos by content (phone_*, camera_*, both_* = something to find; empty_* = nothing there), as for try_images.py.
For each image it takes the highest confidence of any wanted-class detection, then reports, per threshold, how many
phone/camera photos would be detected and how many empty photos would raise a false alarm.

  python sweep_threshold.py --folder work\\own-split\\images\\test --model export-ft2\\webcam-detector-fine-tuned.onnx
  python sweep_threshold.py --folder work\\own-labeled\\images --model export\\webcam-detector-pretrained.onnx --compete
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
from PIL import Image

from wcd import reference as ref
from wcd.common import IMAGE_EXTS

MIN_AREA, MAX_AREA = 0.0005, 0.95  # same area filter as the C# engine defaults


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--folder", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--compete", action="store_true", help="score all classes; a look-alike class (e.g. COCO 'remote') can win")
    ap.add_argument("--iou", type=float, default=0.45)
    ap.add_argument("--max-side", type=int, default=1280)
    ap.add_argument("--max-false-alarm", type=float, default=0.10, help="false-alarm rate allowed when picking an operating point")
    a = ap.parse_args()

    import onnxruntime as ort

    mpath = Path(a.model)
    manifest = json.loads(mpath.with_name("model-manifest.json").read_text())
    class_map = {int(k): v for k, v in manifest["output_class_map"].items()}
    size = manifest["imgsz"]
    sess = ort.InferenceSession(str(mpath), providers=["CPUExecutionProvider"])
    in_name = sess.get_inputs()[0].name

    pos, neg = [], []          # best confidence per image (0.0 = nothing detected)
    for p in sorted(Path(a.folder).iterdir()):
        if p.suffix.lower() not in IMAGE_EXTS:
            continue
        name = p.stem.lower()
        kind = "pos" if name.startswith(("phone_", "camera_", "both_")) else "neg" if name.startswith("empty_") else None
        if kind is None:
            continue
        img = Image.open(p).convert("RGB")
        if a.max_side and max(img.size) > a.max_side:
            k = a.max_side / max(img.size)
            img = img.resize((round(img.width * k), round(img.height * k)), Image.LANCZOS)
        bgr = np.ascontiguousarray(np.asarray(img)[:, :, ::-1])
        h, w = bgr.shape[:2]
        x, r, pad = ref.preprocess(bgr, size)
        out = sess.run(None, {in_name: x})[0]
        best = 0.0
        for d in ref.decode(out, 0.05, a.iou, r, pad, (h, w), class_ids=None if a.compete else set(class_map)):
            if d["class_id"] not in class_map:
                continue
            x1, y1, x2, y2 = d["box"]
            if MIN_AREA <= (x2 - x1) * (y2 - y1) / (w * h) <= MAX_AREA:
                best = max(best, d["confidence"])
        (pos if kind == "pos" else neg).append(best)

    if not pos or not neg:
        sys.exit(f"need both phone_/camera_/both_ and empty_ photos (found {len(pos)} and {len(neg)})")
    print(f"{len(pos)} photos with a phone/camera, {len(neg)} empty photos   (compete={a.compete})\n")
    print(f"{'conf >=':8} {'devices found':16} {'false alarms':14}")
    best_row = None
    for t in [0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]:
        found = sum(c >= t for c in pos)
        fa = sum(c >= t for c in neg)
        print(f"{t:<8.2f} {found:>3}/{len(pos):<3} ({found / len(pos):4.0%})  {fa:>3}/{len(neg):<3} ({fa / len(neg):4.0%})")
        if fa / len(neg) <= a.max_false_alarm and (best_row is None or found > best_row[1]):
            best_row = (t, found, fa)
    if best_row:
        t, found, fa = best_row
        print(f"\nbest threshold with <= {a.max_false_alarm:.0%} false alarms: {t:.2f} -> finds {found}/{len(pos)} ({found / len(pos):.0%}), {fa}/{len(neg)} false alarms")
    else:
        print(f"\nno threshold keeps false alarms <= {a.max_false_alarm:.0%}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
