"""Pure helpers for the box-drawing labeler (kept separate so they can be tested without a display)."""
from __future__ import annotations

MIN_BOX_PX = 4  # smaller than this (in image pixels) is treated as an accidental click


def canvas_box_to_yolo(box, scale: float, img_w: int, img_h: int):
    """(x1, y1, x2, y2) in canvas pixels -> (xc, yc, w, h) normalised to the image, or None if too small.

    `scale` is canvas pixels per image pixel. Corners may be given in any order and are clipped to the image.
    """
    x1, y1, x2, y2 = box
    x1, x2 = sorted((x1 / scale, x2 / scale))
    y1, y2 = sorted((y1 / scale, y2 / scale))
    x1, x2 = max(0.0, x1), min(float(img_w), x2)
    y1, y2 = max(0.0, y1), min(float(img_h), y2)
    if x2 - x1 < MIN_BOX_PX or y2 - y1 < MIN_BOX_PX:
        return None
    return ((x1 + x2) / 2 / img_w, (y1 + y2) / 2 / img_h, (x2 - x1) / img_w, (y2 - y1) / img_h)


def labels_text(boxes, scale: float, img_w: int, img_h: int) -> str:
    """boxes: [(class_id, (x1, y1, x2, y2)), ...] in canvas pixels -> YOLO label file text."""
    lines = []
    for cls, b in boxes:
        n = canvas_box_to_yolo(b, scale, img_w, img_h)
        if n is not None:
            lines.append(f"{cls} {n[0]:.6f} {n[1]:.6f} {n[2]:.6f} {n[3]:.6f}")
    return "".join(line + "\n" for line in lines)
