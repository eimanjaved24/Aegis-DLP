"""Run the exported model over a folder of YOUR OWN test photos and report simple image-level results.

No bounding-box labelling needed: name each photo by what it should contain.
  phone_*.jpg   expects at least one phone        camera_*.jpg  expects at least one camera
  both_*.jpg    expects a phone AND a camera      empty_*.jpg   expects NO detection (desk, books, remotes, tablets...)
Anything else is just listed. Annotated copies are written to --out (keep that folder local: photos may show people).

  python try_images.py --folder G:\\webcam-tests --model export-ft\\webcam-detector-fine-tuned.onnx --conf 0.30
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw

from wcd import reference as ref
from wcd.common import IMAGE_EXTS

MIN_AREA, MAX_AREA = 0.0005, 0.95  # same area filter as the C# engine defaults
COLORS = {"phone": (0, 200, 0), "camera": (255, 140, 0)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--folder", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--conf", type=float, default=0.30)
    ap.add_argument("--iou", type=float, default=0.45)
    ap.add_argument("--max-side", type=int, default=1280)
    ap.add_argument("--out", default="annotated")
    ap.add_argument("--compete", action="store_true",
                    help="score ALL model classes and keep a detection only if a wanted class wins (e.g. the COCO model's "
                         "'remote' beats 'cell phone'); default scores only the wanted classes")
    a = ap.parse_args()

    import onnxruntime as ort

    mpath = Path(a.model)
    manifest = json.loads(mpath.with_name("model-manifest.json").read_text())
    class_map = {int(k): v for k, v in manifest["output_class_map"].items()}
    size = manifest["imgsz"]
    sess = ort.InferenceSession(str(mpath), providers=["CPUExecutionProvider"])
    in_name = sess.get_inputs()[0].name

    out_dir = Path(a.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    files = sorted(p for p in Path(a.folder).iterdir() if p.suffix.lower() in IMAGE_EXTS)
    if not files:
        sys.exit(f"no images in {a.folder}")

    stats = {k: [0, 0] for k in ("phone", "camera", "both", "empty")}   # [images, ok]
    any_dev = {k: 0 for k in stats}                                      # images with ANY phone/camera detection
    print(f"{'image':38} {'expect':8} detections")
    for p in files:
        img = Image.open(p).convert("RGB")
        if a.max_side and max(img.size) > a.max_side:
            k = a.max_side / max(img.size)
            img = img.resize((round(img.width * k), round(img.height * k)), Image.LANCZOS)
        bgr = np.ascontiguousarray(np.asarray(img)[:, :, ::-1])
        h, w = bgr.shape[:2]
        x, r, pad = ref.preprocess(bgr, size)
        out = sess.run(None, {in_name: x})[0]
        dets = []
        for d in ref.decode(out, a.conf, a.iou, r, pad, (h, w), class_ids=None if a.compete else set(class_map)):
            if d["class_id"] not in class_map:
                continue                    # a look-alike class won (only possible with --compete)
            x1, y1, x2, y2 = d["box"]
            if MIN_AREA <= (x2 - x1) * (y2 - y1) / (w * h) <= MAX_AREA:
                dets.append((class_map[d["class_id"]], d["confidence"], (x1, y1, x2, y2)))
        draw = ImageDraw.Draw(img)
        for cls, conf, box in dets:
            draw.rectangle(box, outline=COLORS.get(cls, (255, 0, 0)), width=4)
            draw.text((box[0] + 4, box[1] + 4), f"{cls} {conf:.2f}", fill=COLORS.get(cls, (255, 0, 0)))
        img.save(out_dir / f"{p.stem}.jpg", quality=85)

        kind = next((k for k in stats if p.stem.lower().startswith(k + "_")), None)
        found = {c for c, _, _ in dets}
        ok = None
        if kind:
            ok = {"phone": "phone" in found, "camera": "camera" in found,
                  "both": {"phone", "camera"} <= found, "empty": not dets}[kind]
            stats[kind][0] += 1
            stats[kind][1] += int(ok)
            any_dev[kind] += int(bool(dets))
        text = ", ".join(f"{c} {s:.2f}" for c, s, _ in dets) or "-"
        print(f"{p.name[:38]:38} {kind or '?':8} {text}" + ("" if ok is None else ("   OK" if ok else "   <-- MISS" if kind != "empty" else "   <-- FALSE ALARM")))

    print("\nimage-level summary (conf >= %.2f):" % a.conf)
    for k, (n, ok) in stats.items():
        if n:
            label = "no false alarm" if k == "empty" else f"{k} class found"
            print(f"  {k:7} {ok}/{n}  ({label})")
            if k != "empty":
                print(f"  {'':7} {any_dev[k]}/{n}  (ANY phone/camera detected: what enforcement acts on)")
    print(f"annotated copies in {out_dir}\\ (local only; do not commit)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
