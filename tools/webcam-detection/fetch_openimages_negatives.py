"""Download Open Images photos of look-alike objects (remotes, books, tablets, mice...) as hard NEGATIVES.

They are exported with EMPTY label files, which tells the detector "no phone/camera here". Images that also contain
a phone or camera box are excluded, and the script aborts if any exported label file is not empty.
Needs `pip install fiftyone`. NOT run by its author (no access to the Open Images servers); report any API drift.

  python fetch_openimages_negatives.py --out downloads\\oi-negatives --count 300
  python -m wcd.dataset organize downloads\\oi-negatives work\\oi-neg-raw --prefix neg
  python -m wcd.dataset remap    work\\oi-neg-raw work\\oi-neg --class-map class_maps\\openimages.yaml
Same licenses as the positives (annotations CC BY 4.0, images listed CC BY 2.0, not guaranteed per image).
"""
import argparse
import datetime as dt
import sys
from pathlib import Path

POSITIVE = ["Mobile phone", "Camera"]
LOOKALIKES = ["Remote control", "Book", "Tablet computer", "Computer mouse", "Calculator", "Computer keyboard"]
# With --keep-lookalike-labels the boxes are KEPT (not exported as empty), for models that keep COCO's look-alike
# classes. Order = ids 0..4 = class_maps/oi_lookalikes_to_coco.yaml.
KEEP_LABELS = ["Remote control", "Book", "Computer keyboard", "Computer mouse", "Laptop"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="downloads/oi-negatives")
    ap.add_argument("--count", type=int, default=300, help="negative images to export")
    ap.add_argument("--classes", nargs="+", default=None, help="look-alike classes to load")
    ap.add_argument("--keep-lookalike-labels", action="store_true",
                    help="export the look-alike boxes as labels (ids per class_maps/oi_lookalikes_to_coco.yaml) instead of empty files")
    ap.add_argument("--split", default="test", help="Open Images split to draw from. 'test' avoids FiftyOne preferring "
                    "the phone/camera images already cached from the positives download.")
    a = ap.parse_args()
    if a.classes is None:
        a.classes = KEEP_LABELS if a.keep_lookalike_labels else LOOKALIKES
    elif a.keep_lookalike_labels and a.classes != KEEP_LABELS:
        sys.exit(f"--keep-lookalike-labels needs exactly these classes, in this order: {KEEP_LABELS}")

    import fiftyone as fo
    import fiftyone.zoo as foz
    from fiftyone import ViewField as F

    # Load the look-alike classes TOGETHER with phone/camera so we can see (and drop) images that contain one.
    ds = foz.load_zoo_dataset("open-images-v7", split=a.split, label_types=["detections"],
                              classes=a.classes + POSITIVE, max_samples=a.count * 4,
                              dataset_name=f"oiv7-neg-{dt.date.today()}", drop_existing_dataset=True)
    keep_ids, with_device = [], 0
    for smp in ds.select_fields("ground_truth"):
        dets = smp.ground_truth.detections if smp.ground_truth is not None else []
        if any(d.label in POSITIVE for d in dets):
            with_device += 1
        elif dets:                      # has a look-alike box and no phone/camera box
            keep_ids.append(smp.id)
    print(f"loaded {len(ds)} images: {with_device} contain a phone/camera (excluded), {len(keep_ids)} usable negatives")
    if not keep_ids:
        sys.exit("No usable negatives found. Try --split validation or a larger --count, and tell me this line.")
    view = ds.select(keep_ids).take(min(a.count, len(keep_ids)), seed=51)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    export_classes = KEEP_LABELS if a.keep_lookalike_labels else POSITIVE
    # Without the flag, exporting with classes=POSITIVE drops the look-alike boxes, leaving an empty label file per image.
    view.export(export_dir=str(out), dataset_type=fo.types.YOLOv5Dataset, label_field="ground_truth",
                classes=export_classes, split="train")

    if not a.keep_lookalike_labels:
        bad = [p for p in (out / "labels").rglob("*.txt") if p.read_text().strip()]
        if bad:
            sys.exit(f"ABORT: {len(bad)} exported label files are not empty (e.g. {bad[0]}); do not use this export.")
    n = len(list((out / "images").rglob("*.jpg")))
    (out / "SOURCE.txt").write_text(
        f"Open Images V7 hard negatives, downloaded {dt.date.today()} via FiftyOne. Look-alike classes: {a.classes}.\n"
        f"Images containing {POSITIVE} boxes were excluded. Annotations CC BY 4.0; images listed CC BY 2.0 (not guaranteed per image).\n",
        encoding="utf-8")
    print(f"exported {n} negative images with empty labels to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
