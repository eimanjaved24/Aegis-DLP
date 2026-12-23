"""Reference (NumPy) pre/post-processing for YOLOv8 ONNX models.

Used by benchmark.py, and as a ground truth to compare the C# engine against.
Input frames are HxWx3 BGR uint8 arrays, the same layout the agent's BGR24
buffers have, so results are directly comparable.
"""
from __future__ import annotations

import numpy as np

PAD_VALUE = 114  # Ultralytics letterbox grey


def _axis(src_len: int, dst_len: int):
    """Bilinear sampling table with OpenCV's pixel-centre convention (no antialiasing)."""
    scale = src_len / dst_len
    s = np.maximum((np.arange(dst_len) + 0.5) * scale - 0.5, 0.0)
    lo = np.floor(s).astype(np.int64)
    at_end = lo >= src_len - 1
    lo = np.where(at_end, src_len - 1, lo)
    hi = np.where(at_end, src_len - 1, lo + 1)
    frac = np.where(at_end, 0.0, s - lo).astype(np.float32)
    return lo, hi, frac


def preprocess(frame_bgr: np.ndarray, size: int = 640):
    """Letterbox to size x size. Returns (tensor[1,3,size,size] f32, ratio, (pad_x, pad_y)).

    Same algorithm as the C# YoloPreprocessor (and Ultralytics' cv2.INTER_LINEAR letterbox),
    so both produce the same tensor for the same frame.
    """
    if frame_bgr.ndim != 3 or frame_bgr.shape[2] != 3 or frame_bgr.dtype != np.uint8:
        raise ValueError("frame must be HxWx3 uint8 (BGR)")
    h, w = frame_bgr.shape[:2]
    if h == 0 or w == 0:
        raise ValueError("empty frame")
    r = min(size / h, size / w)
    nh, nw = min(size, max(1, round(h * r))), min(size, max(1, round(w * r)))
    x0, x1, fx = _axis(w, nw)
    y0, y1, fy = _axis(h, nh)
    src = frame_bgr.astype(np.float32)
    top = src[y0][:, x0] + (src[y0][:, x1] - src[y0][:, x0]) * fx[None, :, None]
    bot = src[y1][:, x0] + (src[y1][:, x1] - src[y1][:, x0]) * fx[None, :, None]
    resized = (top + (bot - top) * fy[:, None, None]) / 255.0           # nh x nw x 3 (BGR)
    canvas = np.full((size, size, 3), PAD_VALUE / 255.0, np.float32)
    ptop, pleft = (size - nh) // 2, (size - nw) // 2
    canvas[ptop:ptop + nh, pleft:pleft + nw] = resized[:, :, ::-1]      # -> RGB
    return np.ascontiguousarray(np.transpose(canvas, (2, 0, 1))[None]), r, (pleft, ptop)


def nms(xyxy: np.ndarray, scores: np.ndarray, classes: np.ndarray, iou_thres: float):
    """Class-aware greedy NMS. Returns kept indices, highest score first."""
    keep = []
    for c in np.unique(classes):
        idx = np.where(classes == c)[0]
        idx = idx[np.argsort(-scores[idx])]
        while idx.size:
            i = idx[0]
            keep.append(i)
            if idx.size == 1:
                break
            rest = idx[1:]
            xx1 = np.maximum(xyxy[i, 0], xyxy[rest, 0])
            yy1 = np.maximum(xyxy[i, 1], xyxy[rest, 1])
            xx2 = np.minimum(xyxy[i, 2], xyxy[rest, 2])
            yy2 = np.minimum(xyxy[i, 3], xyxy[rest, 3])
            inter = np.clip(xx2 - xx1, 0, None) * np.clip(yy2 - yy1, 0, None)
            area_i = (xyxy[i, 2] - xyxy[i, 0]) * (xyxy[i, 3] - xyxy[i, 1])
            area_r = (xyxy[rest, 2] - xyxy[rest, 0]) * (xyxy[rest, 3] - xyxy[rest, 1])
            iou = inter / np.maximum(area_i + area_r - inter, 1e-9)
            idx = rest[iou <= iou_thres]
    keep.sort(key=lambda k: -scores[k])
    return keep


def decode(output: np.ndarray, conf_thres: float, iou_thres: float, ratio: float,
           pad: tuple[int, int], orig_hw: tuple[int, int], class_ids=None, compete: bool = False):
    """Decode a YOLOv8 head output of shape (1, 4+nc, N).

    Returns [{"class_id", "confidence", "box": [x1, y1, x2, y2]}] in original
    frame pixels. class_ids optionally restricts which model classes are scored
    (e.g. {67} for COCO "cell phone"). With compete=True all classes are scored and only detections won by a
    wanted class are kept; the C# engine's CompeteWithOtherClasses option does the same (its default).
    """
    if output.ndim != 3 or output.shape[0] != 1 or output.shape[1] >= output.shape[2]:
        raise ValueError(f"unexpected output shape {output.shape}; expected (1, 4+nc, N)")
    pred = output[0].T
    boxes, scores = pred[:, :4], pred[:, 4:]
    if class_ids is not None and not compete:
        # Score only the wanted classes (e.g. COCO "cell phone"): an object the model calls "remote" 0.40 /
        # "cell phone" 0.35 still counts as a phone.
        ids = np.array(sorted(class_ids))
        cls = ids[scores[:, ids].argmax(1)]
    else:
        cls = scores.argmax(1)
    conf = scores[np.arange(len(pred)), cls]
    keep = conf >= conf_thres
    if class_ids is not None and compete:
        # Every class competes; a detection counts only if a WANTED class wins (a "remote" beats a "cell phone").
        keep &= np.isin(cls, list(class_ids))
    boxes, conf, cls = boxes[keep], conf[keep], cls[keep]
    if not len(boxes):
        return []
    xyxy = np.stack([boxes[:, 0] - boxes[:, 2] / 2, boxes[:, 1] - boxes[:, 3] / 2,
                     boxes[:, 0] + boxes[:, 2] / 2, boxes[:, 1] + boxes[:, 3] / 2], 1)
    xyxy[:, [0, 2]] = (xyxy[:, [0, 2]] - pad[0]) / ratio
    xyxy[:, [1, 3]] = (xyxy[:, [1, 3]] - pad[1]) / ratio
    h, w = orig_hw
    xyxy[:, [0, 2]] = xyxy[:, [0, 2]].clip(0, w)
    xyxy[:, [1, 3]] = xyxy[:, [1, 3]].clip(0, h)
    out = []
    for k in nms(xyxy, conf, cls, iou_thres):
        if xyxy[k, 2] - xyxy[k, 0] < 1 or xyxy[k, 3] - xyxy[k, 1] < 1:
            continue  # degenerate after clipping
        out.append({"class_id": int(cls[k]), "confidence": float(conf[k]),
                    "box": [float(v) for v in xyxy[k]]})
    return out
