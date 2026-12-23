"""Image-level recall vs false-alarm trade-off across confidence thresholds, from ONE pass over a folder.

Name photos by content (phone_*, camera_*, both_* = something to find; empty_* = nothing there), as for try_images.py.
For each image it takes the highest confidence of any wanted-class detection, then reports, per threshold, how many
phone/camera photos would be detected and how many empty photos would raise a false alarm. A folder may hold only
phone photos or only empty photos (the other column then shows n/a). `--at` adds a per-phone / per-object breakdown.

  python sweep_threshold.py --folder G:\\final-test-v2\\main --model export-coco-ft\\webcam-detector-fine-tuned.onnx --compete --at 0.25
"""
import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
from PIL import Image

from wcd import reference as ref
from wcd.common import IMAGE_EXTS

MIN_AREA, MAX_AREA = 0.0005, 0.95  # same area filter as the C# engine defaults


def token_of(stem: str) -> str:
    parts = stem.split("_")
    return parts[1] if len(parts) > 1 else stem


def pct(n: int, d: int) -> str:
    return "  n/a" if d == 0 else f"{n / d:4.0%}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--folder", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--compete", action="store_true", help="score all classes; a look-alike class (e.g. COCO 'remote') can win")
    ap.add_argument("--iou", type=float, default=0.45)
    ap.add_argument("--max-side", type=int, default=1280)
    ap.add_argument("--max-false-alarm", type=float, default=0.10, help="false-alarm rate allowed when picking an operating point")
    ap.add_argument("--at", type=float, default=None, help="also print a per-phone / per-object breakdown at this confidence")
    a = ap.parse_args()

    import onnxruntime as ort

    mpath = Path(a.model)
    manifest = json.loads(mpath.with_name("model-manifest.json").read_text())
    class_map = {int(k): v for k, v in manifest["output_class_map"].items()}
    size = manifest["imgsz"]
    sess = ort.InferenceSession(str(mpath), providers=["CPUExecutionProvider"])
    in_name = sess.get_inputs()[0].name

    pos, neg = [], []          # (token, best confidence); confidence 0.0 = nothing detected
    for p in sorted(Path(a.folder).iterdir()):
        if p.suffix.lower() not in IMAGE_EXTS:
            continue
        name = p.stem.lower()
        kind = "pos" if name.startswith(("phone_", "camera_", "both_")) else "neg" if name.startswith("empty_") else None
        if kind is None:
            continue
        img = Image.open(p).convert("RGB")
        orig_size = f"{img.width}x{img.height}"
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
        (pos if kind == "pos" else neg).append((token_of(p.stem), best, orig_size))

    if not pos and not neg:
        sys.exit("no phone_/camera_/both_/empty_ photos found in that folder")
    pc, nc = [c for _, c, _ in pos], [c for _, c, _ in neg]
    print(f"{len(pos)} photos with a phone/camera, {len(neg)} empty photos   (compete={a.compete})\n")
    print(f"{'conf >=':8} {'devices found':16} {'false alarms':14}")
    best_row = None
    for t in [0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80]:
        found, fa = sum(c >= t for c in pc), sum(c >= t for c in nc)
        print(f"{t:<8.2f} {found:>3}/{len(pc):<3} ({pct(found, len(pc))})  {fa:>3}/{len(nc):<3} ({pct(fa, len(nc))})")
        if pc and nc and fa / len(nc) <= a.max_false_alarm and (best_row is None or found > best_row[1]):
            best_row = (t, found, fa)
    if best_row:
        t, found, fa = best_row
        print(f"\nbest threshold with <= {a.max_false_alarm:.0%} false alarms: {t:.2f} -> finds {found}/{len(pc)} ({found / len(pc):.0%}), {fa}/{len(nc)} false alarms")
    elif pc and nc:
        print(f"\nno threshold keeps false alarms <= {a.max_false_alarm:.0%}")

    if a.at is not None:
        for title, rows, hit in (("phones found per model", pos, True), ("false alarms per object", neg, False)):
            if not rows:
                continue
            per = defaultdict(lambda: [0, 0])
            for tok, c, _ in rows:
                per[tok][1] += 1
                per[tok][0] += int(c >= a.at)
            print(f"\n{title} at conf >= {a.at:.2f}:")
            for tok, (n, d) in sorted(per.items(), key=lambda kv: kv[1][0] / kv[1][1] if hit else -kv[1][0] / kv[1][1]):
                print(f"  {tok:20} {n}/{d}")
        for title, rows in (("phones found by image size", pos), ("false alarms by image size", neg)):
            if not rows:
                continue
            per = defaultdict(lambda: [0, 0])
            for _, c, size_str in rows:
                per[size_str][1] += 1
                per[size_str][0] += int(c >= a.at)
            print(f"\n{title} at conf >= {a.at:.2f}  (different sizes = different cameras):")
            for size_str, (n, d) in sorted(per.items()):
                print(f"  {size_str:12} {n}/{d}  ({n / d:.0%})")
    return 0


if __name__ == "__main__":
    sys.exit(main())