"""Dataset pipeline: organize -> remap -> validate -> split -> stats.

Every step reads/writes YOLO detection format (images/ + labels/).
Nothing is downloaded, relabelled or invented here: unlabeled images are
skipped, never assumed to be "no object" negatives.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import shutil
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, replace
from pathlib import Path

import yaml
from PIL import Image

from .common import CLASSES, IMAGE_EXTS, Box, format_box, parse_label_text

SPLITS = ("train", "val", "test")


# ---------------------------------------------------------------- discovery
def _label_for(img: Path) -> Path | None:
    cands = [img.with_suffix(".txt")]
    parts = list(img.parts)
    for idx in range(len(parts) - 2, -1, -1):
        if parts[idx] == "images":
            p = parts.copy()
            p[idx] = "labels"
            cands.append(Path(*p).with_suffix(".txt"))
            break
    return next((c for c in cands if c.is_file()), None)


def find_pairs(root: Path):
    """[(image, label_or_None)] for every image under root (sorted)."""
    root = Path(root)
    imgs = sorted(p for p in root.rglob("*") if p.suffix.lower() in IMAGE_EXTS)
    return [(i, _label_for(i)) for i in imgs]


def _safe(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "-", s).strip("-") or "src"


# ----------------------------------------------------------------- organize
def organize(src, dst, prefix: str | None = None) -> dict:
    """Copy a downloaded dataset (any common YOLO layout) into dst/images + dst/labels.

    Files are prefixed with the source name so several datasets can be merged
    without name collisions, and so provenance stays visible.
    """
    src, dst = Path(src), Path(dst)
    prefix = _safe(prefix or src.name)
    (dst / "images").mkdir(parents=True, exist_ok=True)
    (dst / "labels").mkdir(parents=True, exist_ok=True)
    used = {p.stem for p in (dst / "images").iterdir()}
    report = {"copied": 0, "unlabeled_skipped": []}
    for img, lab in find_pairs(src):
        if lab is None:
            report["unlabeled_skipped"].append(str(img))
            continue
        base = f"{prefix}_{img.stem}"
        stem, n = base, 0
        while stem in used:
            n += 1
            stem = f"{base}-{n}"
        used.add(stem)
        shutil.copy2(img, dst / "images" / f"{stem}{img.suffix.lower()}")
        shutil.copy2(lab, dst / "labels" / f"{stem}.txt")
        report["copied"] += 1
    return report


# -------------------------------------------------------------------- remap
@dataclass
class ClassMap:
    mapping: dict            # source id -> target id | None (drop)
    unmapped: str = "error"  # "error" | "drop"

    def target(self, src_id: int):
        if src_id in self.mapping:
            return self.mapping[src_id]
        if self.unmapped == "drop":
            return None
        raise ValueError(f"source class id {src_id} not in class map "
                         "(add it, or set `unmapped: drop`)")


def load_class_map(path) -> ClassMap:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    out = {}
    for k, v in (data.get("mapping") or {}).items():
        if v is None:
            out[int(k)] = None
        elif v in CLASSES:
            out[int(k)] = CLASSES.index(v)
        else:
            raise ValueError(f"target class {v!r} must be one of {CLASSES} or null")
    unmapped = data.get("unmapped", "error")
    if unmapped not in ("error", "drop"):
        raise ValueError("`unmapped` must be 'error' or 'drop'")
    return ClassMap(out, unmapped)


def remap(src, dst, cmap: ClassMap) -> dict:
    """Rewrite class ids to the project mapping (0=phone, 1=camera).

    Images whose objects were ALL dropped are removed (they may still contain
    unlabeled phones/cameras, so they are unsafe as negatives). Images that
    were genuinely empty in the source stay as negatives.
    """
    src, dst = Path(src), Path(dst)
    (dst / "images").mkdir(parents=True, exist_ok=True)
    (dst / "labels").mkdir(parents=True, exist_ok=True)
    rep = {"written": 0, "boxes_dropped": 0, "images_removed_no_target_objects": 0,
           "unlabeled_skipped": 0, "bad_label_files": []}
    for img, lab in find_pairs(src):
        if lab is None:
            rep["unlabeled_skipped"] += 1
            continue
        boxes, errs = parse_label_text(lab.read_text(encoding="utf-8", errors="replace"))
        if errs:
            rep["bad_label_files"].append(str(lab))
            continue
        out: list[Box] = []
        for b in boxes:
            t = cmap.target(b.cls)
            if t is None:
                rep["boxes_dropped"] += 1
            else:
                out.append(replace(b, cls=t))
        if boxes and not out:
            rep["images_removed_no_target_objects"] += 1
            continue
        shutil.copy2(img, dst / "images" / img.name)
        (dst / "labels" / f"{img.stem}.txt").write_text(
            "".join(format_box(b) + "\n" for b in out), encoding="utf-8")
        rep["written"] += 1
    return rep


# ----------------------------------------------------------------- validate
def validate(root, n_classes: int = len(CLASSES)) -> dict:
    root = Path(root)
    rep = {"images": 0, "labeled": 0, "errors": [], "warnings": []}
    matched = set()
    for img, lab in find_pairs(root):
        rep["images"] += 1
        try:
            with Image.open(img) as im:
                im.verify()
        except Exception as e:  # noqa: BLE001 - report any decode failure
            rep["errors"].append(f"{img}: unreadable image ({e})")
        if lab is None:
            rep["warnings"].append(f"{img}: no label file")
            continue
        matched.add(lab.resolve())
        rep["labeled"] += 1
        boxes, errs = parse_label_text(
            lab.read_text(encoding="utf-8", errors="replace"), n_classes)
        rep["errors"] += [f"{lab}:{ln}: {msg}" for ln, msg in errs]
        if len(set(boxes)) != len(boxes):
            rep["warnings"].append(f"{lab}: duplicate boxes")
    for lab in root.rglob("*.txt"):
        if "labels" in lab.parts and lab.resolve() not in matched:
            rep["warnings"].append(f"{lab}: label without image")
    rep["ok"] = not rep["errors"]
    return rep


# -------------------------------------------------------------------- split
_RF = re.compile(r"_(jpg|jpeg|png)\.rf\.[0-9a-f]+$", re.I)


def group_key(stem: str, group_regex: str | None = None) -> str:
    """Images that must stay in the same split (augmented copies of one photo).

    Default strips Roboflow's `_jpg.rf.<hash>` suffix; --group-regex lets you
    supply your own (first capture group is the key).
    """
    if group_regex:
        m = re.search(group_regex, stem)
        if m:
            return m.group(1)
    return _RF.sub("", stem)


def split(src, dst, ratios=(0.8, 0.1, 0.1), seed: int = 42,
          group_regex: str | None = None) -> dict:
    src, dst = Path(src), Path(dst)
    if abs(sum(ratios) - 1.0) > 1e-6 or any(r < 0 for r in ratios):
        raise ValueError("ratios must be non-negative and sum to 1")
    if dst.exists() and any(dst.iterdir()):
        raise FileExistsError(f"{dst} is not empty; choose a new folder")
    pairs = [(i, l) for i, l in find_pairs(src) if l is not None]
    if not pairs:
        raise ValueError("no labeled images found")
    groups = defaultdict(list)
    for i, l in pairs:
        groups[group_key(i.stem, group_regex)].append((i, l))
    keys = sorted(groups)
    random.Random(seed).shuffle(keys)
    total = len(pairs)
    targets = [r * total for r in ratios]
    counts = [0, 0, 0]
    assign = {s: [] for s in SPLITS}
    live = [j for j in range(3) if ratios[j] > 0]
    for k in keys:
        j = max(live, key=lambda j: targets[j] - counts[j])
        assign[SPLITS[j]].extend(groups[k])
        counts[j] += len(groups[k])
    for name, items in assign.items():
        if not items:
            continue
        (dst / "images" / name).mkdir(parents=True)
        (dst / "labels" / name).mkdir(parents=True)
        for img, lab in items:
            shutil.copy2(img, dst / "images" / name / img.name)
            shutil.copy2(lab, dst / "labels" / name / f"{img.stem}.txt")
    data = {"train": "images/train", "val": "images/val",
            "names": {i: n for i, n in enumerate(CLASSES)}}
    if assign["test"]:
        data["test"] = "images/test"
    # no `path:` key -> Ultralytics resolves relative to this file's folder
    (dst / "data.yaml").write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return {"seed": seed, "groups": len(groups),
            "images": {s: len(v) for s, v in assign.items()}}


# -------------------------------------------------------------------- stats
def _split_of(img: Path) -> str:
    for p in img.parts:
        if p in SPLITS:
            return p
    return "all"


def stats(root) -> dict:
    out = defaultdict(lambda: {"images": 0, "empty_images": 0, "boxes": Counter(),
                               "area_buckets": Counter(), "sizes": Counter()})
    for img, lab in find_pairs(Path(root)):
        s = out[_split_of(img)]
        s["images"] += 1
        try:
            with Image.open(img) as im:
                s["sizes"][f"{im.width}x{im.height}"] += 1
        except Exception:  # noqa: BLE001
            s["sizes"]["unreadable"] += 1
        if lab is None:
            continue
        boxes, _ = parse_label_text(lab.read_text(encoding="utf-8", errors="replace"))
        if not boxes:
            s["empty_images"] += 1
        for b in boxes:
            s["boxes"][CLASSES[b.cls] if b.cls < len(CLASSES) else f"id{b.cls}"] += 1
            a = b.w * b.h
            s["area_buckets"]["<0.1% (tiny)" if a < 0.001 else
                              "0.1-1% (small)" if a < 0.01 else
                              "1-10%" if a < 0.10 else ">10%"] += 1
    return {k: {"images": v["images"], "empty_images": v["empty_images"],
                "boxes": dict(v["boxes"]), "box_area_vs_image": dict(v["area_buckets"]),
                "top_image_sizes": dict(v["sizes"].most_common(5))}
            for k, v in sorted(out.items())}


# ---------------------------------------------------------------------- CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m wcd.dataset")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("organize"); p.add_argument("src"); p.add_argument("dst"); p.add_argument("--prefix")
    p = sub.add_parser("remap"); p.add_argument("src"); p.add_argument("dst"); p.add_argument("--class-map", required=True)
    p = sub.add_parser("validate"); p.add_argument("root")
    p = sub.add_parser("split"); p.add_argument("src"); p.add_argument("dst")
    p.add_argument("--ratios", type=float, nargs=3, default=[0.8, 0.1, 0.1])
    p.add_argument("--seed", type=int, default=42); p.add_argument("--group-regex")
    p = sub.add_parser("stats"); p.add_argument("root")
    a = ap.parse_args(argv)

    if a.cmd == "organize":
        res = organize(a.src, a.dst, a.prefix)
    elif a.cmd == "remap":
        res = remap(a.src, a.dst, load_class_map(a.class_map))
    elif a.cmd == "validate":
        res = validate(a.root)
    elif a.cmd == "split":
        res = split(a.src, a.dst, tuple(a.ratios), a.seed, a.group_regex)
    else:
        res = stats(a.root)
    print(json.dumps(res, indent=2))
    return 0 if res.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())
