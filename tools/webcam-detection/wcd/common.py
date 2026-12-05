"""Shared constants and YOLO label parsing."""
from __future__ import annotations

import math
from dataclasses import dataclass

# Single source of truth for the fine-tuned model's class order.
# Must match docs/webcam-privacy-contract.md (`phone`, `camera`).
CLASSES = ["phone", "camera"]
IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".bmp", ".webp"}

# The official YOLOv8 / COCO 80-class names, in model output order. Used when fine-tuning keeps the full COCO head
# so look-alike classes (remote, book, keyboard...) still compete with "cell phone".
COCO80 = ("person bicycle car motorcycle airplane bus train truck boat traffic_light fire_hydrant stop_sign "
          "parking_meter bench bird cat dog horse sheep cow elephant bear zebra giraffe backpack umbrella handbag tie "
          "suitcase frisbee skis snowboard sports_ball kite baseball_bat baseball_glove skateboard surfboard "
          "tennis_racket bottle wine_glass cup fork knife spoon bowl banana apple sandwich orange broccoli carrot "
          "hot_dog pizza donut cake chair couch potted_plant bed dining_table toilet tv laptop mouse remote keyboard "
          "cell_phone microwave oven toaster sink refrigerator book clock vase scissors teddy_bear hair_drier "
          "toothbrush")
COCO80 = [n.replace("_", " ") for n in COCO80.split()]
assert len(COCO80) == 80 and COCO80[63:68] == ["laptop", "mouse", "remote", "keyboard", "cell phone"] and COCO80[73] == "book"

TOL = 1e-3  # tolerance for rounding in exported labels


@dataclass(frozen=True)
class Box:
    cls: int
    xc: float
    yc: float
    w: float
    h: float


def parse_label_text(text: str, n_classes: int | None = None):
    """Parse a YOLO detection label file.

    Returns (boxes, errors). errors is a list of (line_number, message).
    A line with any error is not included in boxes.
    """
    boxes: list[Box] = []
    errors: list[tuple[int, str]] = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 5:
            errors.append((i, f"expected 5 fields, got {len(parts)} "
                              "(segmentation/pose labels are not supported)"))
            continue
        try:
            cls = int(parts[0])
            xc, yc, w, h = (float(p) for p in parts[1:])
        except ValueError:
            errors.append((i, "non-numeric field"))
            continue
        if not all(math.isfinite(v) for v in (xc, yc, w, h)):
            errors.append((i, "non-finite value"))
            continue
        if cls < 0 or (n_classes is not None and cls >= n_classes):
            errors.append((i, f"class id {cls} out of range"))
            continue
        if w <= 0 or h <= 0:
            errors.append((i, "box width/height must be > 0"))
            continue
        if any(v < -TOL or v > 1 + TOL for v in (xc, yc, w, h)):
            errors.append((i, "coordinate outside 0..1 (not normalised?)"))
            continue
        if (xc - w / 2 < -TOL or xc + w / 2 > 1 + TOL
                or yc - h / 2 < -TOL or yc + h / 2 > 1 + TOL):
            errors.append((i, "box extends outside the image"))
            continue
        boxes.append(Box(cls, xc, yc, w, h))
    return boxes, errors


def format_box(b: Box) -> str:
    return f"{b.cls} {b.xc:.6f} {b.yc:.6f} {b.w:.6f} {b.h:.6f}"
