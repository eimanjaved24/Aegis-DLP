"""Fine-tune YOLOv8n on the prepared dataset (CPU-friendly defaults).

Writes training_report.json. The report's `status` is "fine-tuned" ONLY if
training and the final evaluation both completed in this run.
"""
import argparse
import json
import sys
import time
from pathlib import Path

import yaml

from wcd.common import CLASSES, COCO80


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="data.yaml produced by `wcd.dataset split`")
    ap.add_argument("--model", default="yolov8n.pt", help="official pretrained nano weights")
    ap.add_argument("--imgsz", type=int, default=640)
    ap.add_argument("--epochs", type=int, default=30)
    ap.add_argument("--batch", type=int, default=8)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--patience", type=int, default=10)
    ap.add_argument("--fraction", type=float, default=1.0, help="use a fraction of train set (quick CPU trials)")
    ap.add_argument("--project", default="runs", help="output folder (made absolute; Ultralytics otherwise puts it under the git root)")
    ap.add_argument("--name", default="phone-camera")
    ap.add_argument("--names", choices=("project", "coco80"), default="project",
                    help="class set in data.yaml: project = phone/camera (2 classes); coco80 = keep the full COCO head so "
                         "look-alikes (remote, book...) still compete with 'cell phone'")
    ap.add_argument("--freeze", type=int, default=None, help="freeze the first N layers (e.g. 10 = the backbone) to protect "
                    "pretrained features when fine-tuning on little data")
    ap.add_argument("--resume", metavar="LAST_PT", help="continue an interrupted run from its weights/last.pt (other options come from the saved run)")
    a = ap.parse_args()

    data = Path(a.data)
    cfg = yaml.safe_load(data.read_text(encoding="utf-8"))
    names = [cfg["names"][k] for k in sorted(cfg["names"])] if isinstance(cfg["names"], dict) else cfg["names"]
    expected = CLASSES if a.names == "project" else COCO80
    if names != expected:
        sys.exit(f"data.yaml names do not match --names {a.names} ({len(names)} names in the file, expected {len(expected)})")
    train_dir = data.parent / cfg["train"]
    if not train_dir.is_dir() or not any(train_dir.iterdir()):
        sys.exit(f"no training images at {train_dir}")

    from ultralytics import YOLO  # imported late so --help works without it

    t0 = time.time()
    if a.resume:
        model = YOLO(a.resume)
        model.train(resume=True)
    else:
        model = YOLO(a.model)
        model.train(data=str(data), imgsz=a.imgsz, epochs=a.epochs, batch=a.batch, device="cpu",
                    workers=a.workers, patience=a.patience, fraction=a.fraction, freeze=a.freeze,
                    project=str(Path(a.project).resolve()), name=a.name, exist_ok=False)
    save_dir = Path(model.trainer.save_dir)
    imgsz = int(model.trainer.args.imgsz)        # correct even when resuming
    epochs = int(model.trainer.args.epochs)
    best = Path(model.trainer.best)
    final = YOLO(str(best))
    split = "test" if "test" in cfg else "val"
    m = final.val(data=str(data), split=split, imgsz=imgsz, device="cpu", batch=1,
                  project=str(save_dir), name="test-eval", exist_ok=True)
    per_class = {expected[int(c)]: {"precision": float(m.box.p[i]), "recall": float(m.box.r[i]),
                                   "map50": float(m.box.ap50[i]), "map50_95": float(m.box.ap[i])}
                 for i, c in enumerate(m.box.ap_class_index)}
    report = {"status": "fine-tuned", "weights": str(best), "base_model": a.model, "save_dir": str(save_dir),
              "eval_split": split, "imgsz": imgsz, "epochs_requested": epochs,
              "map50": float(m.box.map50), "map50_95": float(m.box.map),
              "per_class": per_class, "train_seconds": round(time.time() - t0),
              "args": vars(a)}
    out = save_dir / "training_report.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
