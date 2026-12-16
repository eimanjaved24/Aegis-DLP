"""Download Open Images V7 detections for "Mobile phone" and "Camera" and export them in YOLO format.

Needs `pip install fiftyone` (large; dev machine only) and internet. Downloads images from the Open Images
servers via FiftyOne's zoo. NOTE: not run by the author (no access to those servers from the authoring
sandbox) - report any API drift.

Licenses: Open Images annotations are CC BY 4.0 and the images are listed as CC BY 2.0, but Google does not
guarantee that per image. A SOURCE.txt is written next to the data; keep it and credit accordingly.

  python fetch_openimages.py --out downloads\\openimages --train 1500 --val 300
  python -m wcd.dataset organize downloads\\openimages work\\oiv7 --prefix oiv7
  python -m wcd.dataset remap    work\\oiv7 work\\oiv7-remapped --class-map class_maps\\openimages.yaml
"""
import argparse
import datetime as dt
import sys
from pathlib import Path

CLASSES = ["Mobile phone", "Camera"]  # exported in THIS order -> ids 0, 1 (matches class_maps/openimages.yaml)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="downloads/openimages")
    ap.add_argument("--train", type=int, default=1500, help="max train-split samples to download")
    ap.add_argument("--val", type=int, default=300, help="max validation-split samples to download")
    a = ap.parse_args()

    import fiftyone as fo
    import fiftyone.zoo as foz

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    for split, n, export_split in (("train", a.train, "train"), ("validation", a.val, "val")):
        if n <= 0:
            continue
        ds = foz.load_zoo_dataset("open-images-v7", split=split, label_types=["detections"],
                                  classes=CLASSES, max_samples=n, dataset_name=f"oiv7-{split}-{dt.date.today()}",
                                  drop_existing_dataset=True)
        ds.export(export_dir=str(out), dataset_type=fo.types.YOLOv5Dataset, label_field="ground_truth",
                  classes=CLASSES, split=export_split)
        print(f"{split}: exported {len(ds)} samples")
    (out / "SOURCE.txt").write_text(
        f"Open Images V7 (https://storage.googleapis.com/openimages/web/index.html)\n"
        f"Downloaded {dt.date.today()} via FiftyOne zoo, classes {CLASSES}, train<= {a.train}, val<= {a.val}.\n"
        f"Annotations: CC BY 4.0. Images: listed as CC BY 2.0 (not guaranteed per image; verify before redistribution).\n",
        encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
