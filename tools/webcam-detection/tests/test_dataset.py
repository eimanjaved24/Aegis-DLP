from pathlib import Path

import pytest
import yaml
from PIL import Image

from wcd import dataset as ds
from wcd.common import parse_label_text


def mk(root: Path, name: str, label: str | None, size=(64, 48), layout="split"):
    (root / "images").mkdir(parents=True, exist_ok=True)
    (root / "labels").mkdir(parents=True, exist_ok=True)
    Image.new("RGB", size, (10, 20, 30)).save(root / "images" / f"{name}.jpg")
    if label is not None:
        (root / "labels" / f"{name}.txt").write_text(label)


def test_parse_valid_and_invalid():
    boxes, errs = parse_label_text("0 0.5 0.5 0.2 0.2\n1 0.1 0.1 0.2 0.2\n", 2)
    assert len(boxes) == 2 and not errs
    for bad in ["2 0.5 0.5 0.2 0.2", "0 0.5 0.5 0 0.2", "0 1.5 0.5 0.2 0.2",
                "0 0.99 0.5 0.2 0.2", "0 0.5 0.5 0.2", "0 a b c d", "0 nan 0.5 0.2 0.2"]:
        b, e = parse_label_text(bad, 2)
        assert not b and e, bad


def test_organize_prefixes_and_skips_unlabeled(tmp_path):
    src = tmp_path / "src"
    mk(src, "a", "0 0.5 0.5 0.2 0.2\n")
    mk(src, "b", None)
    rep = ds.organize(src, tmp_path / "out", prefix="my set")
    assert rep["copied"] == 1 and len(rep["unlabeled_skipped"]) == 1
    assert (tmp_path / "out/images/my-set_a.jpg").exists()
    assert (tmp_path / "out/labels/my-set_a.txt").exists()
    # second dataset with same filename must not collide
    src2 = tmp_path / "src2"
    mk(src2, "a", "1 0.5 0.5 0.2 0.2\n")
    ds.organize(src2, tmp_path / "out", prefix="my set")
    assert len(list((tmp_path / "out/images").iterdir())) == 2


def test_remap_drops_and_keeps_negatives(tmp_path):
    src = tmp_path / "src"
    mk(src, "both", "5 0.3 0.3 0.1 0.1\n7 0.6 0.6 0.1 0.1\n")
    mk(src, "onlyother", "9 0.5 0.5 0.2 0.2\n")
    mk(src, "empty", "")
    cm = tmp_path / "cm.yaml"
    cm.write_text(yaml.safe_dump({"mapping": {5: "phone", 7: "camera", 9: None}}))
    rep = ds.remap(src, tmp_path / "out", ds.load_class_map(cm))
    assert rep["written"] == 2
    assert rep["images_removed_no_target_objects"] == 1
    assert rep["boxes_dropped"] == 1
    lines = (tmp_path / "out/labels/both.txt").read_text().split("\n")
    assert lines[0].startswith("0 ") and lines[1].startswith("1 ")
    assert (tmp_path / "out/labels/empty.txt").read_text() == ""


def test_remap_unmapped_errors_unless_drop(tmp_path):
    src = tmp_path / "src"
    mk(src, "x", "3 0.5 0.5 0.2 0.2\n")
    cm = tmp_path / "cm.yaml"
    cm.write_text(yaml.safe_dump({"mapping": {5: "phone"}}))
    with pytest.raises(ValueError):
        ds.remap(src, tmp_path / "o1", ds.load_class_map(cm))
    cm.write_text(yaml.safe_dump({"mapping": {5: "phone"}, "unmapped": "drop"}))
    assert ds.remap(src, tmp_path / "o2", ds.load_class_map(cm))["images_removed_no_target_objects"] == 1


def test_class_map_rejects_unknown_target(tmp_path):
    cm = tmp_path / "cm.yaml"
    cm.write_text(yaml.safe_dump({"mapping": {1: "laptop"}}))
    with pytest.raises(ValueError):
        ds.load_class_map(cm)


def test_validate_flags_bad_labels_and_images(tmp_path):
    root = tmp_path / "d"
    mk(root, "good", "0 0.5 0.5 0.2 0.2\n")
    mk(root, "badbox", "0 0.95 0.5 0.2 0.2\n")
    mk(root, "badcls", "4 0.5 0.5 0.2 0.2\n")
    (root / "images" / "corrupt.jpg").write_bytes(b"not an image")
    (root / "labels" / "corrupt.txt").write_text("0 0.5 0.5 0.2 0.2\n")
    (root / "labels" / "orphan.txt").write_text("0 0.5 0.5 0.2 0.2\n")
    rep = ds.validate(root)
    assert not rep["ok"]
    joined = "\n".join(rep["errors"])
    assert "badbox" in joined and "badcls" in joined and "corrupt.jpg" in joined
    assert "good" not in joined
    assert any("orphan" in w for w in rep["warnings"])


def test_validate_ok(tmp_path):
    root = tmp_path / "d"
    mk(root, "a", "0 0.5 0.5 0.2 0.2\n")
    assert ds.validate(root)["ok"]


def _big(root, n=30):
    for i in range(n):
        mk(root, f"img{i}_jpg.rf.{i:08x}", f"{i % 2} 0.5 0.5 0.2 0.2\n")
        # an augmented sibling of the same photo
        mk(root, f"img{i}_jpg.rf.{i + 1000:08x}", f"{i % 2} 0.5 0.5 0.2 0.2\n")


def test_split_is_deterministic_grouped_and_proportional(tmp_path):
    src = tmp_path / "src"
    _big(src)
    r1 = ds.split(src, tmp_path / "o1", seed=7)
    r2 = ds.split(src, tmp_path / "o2", seed=7)
    assert r1 == r2
    assert sum(r1["images"].values()) == 60
    assert r1["images"]["train"] > r1["images"]["val"] >= 1
    # no photo group spans two splits
    seen = {}
    for s in ("train", "val", "test"):
        d = tmp_path / "o1/images" / s
        if not d.exists():
            continue
        for f in d.iterdir():
            g = ds.group_key(f.stem)
            assert seen.setdefault(g, s) == s
    data = yaml.safe_load((tmp_path / "o1/data.yaml").read_text())
    assert data["names"] == {0: "phone", 1: "camera"} and "path" not in data
    # same seed on same layout -> same assignment of files
    assert sorted(p.name for p in (tmp_path / "o1/images/val").iterdir()) == \
           sorted(p.name for p in (tmp_path / "o2/images/val").iterdir())


def test_split_refuses_nonempty_and_bad_ratios(tmp_path):
    src = tmp_path / "src"
    mk(src, "a", "0 0.5 0.5 0.2 0.2\n")
    (tmp_path / "o").mkdir()
    (tmp_path / "o/x").write_text("x")
    with pytest.raises(FileExistsError):
        ds.split(src, tmp_path / "o")
    with pytest.raises(ValueError):
        ds.split(src, tmp_path / "o2", ratios=(0.5, 0.5, 0.5))


def test_stats(tmp_path):
    root = tmp_path / "d"
    mk(root, "a", "0 0.5 0.5 0.01 0.01\n1 0.5 0.5 0.5 0.5\n")
    mk(root, "b", "")
    s = ds.stats(root)["all"]
    assert s["images"] == 2 and s["empty_images"] == 1
    assert s["boxes"] == {"phone": 1, "camera": 1}
    assert s["box_area_vs_image"]["<0.1% (tiny)"] == 1


def test_cli_validate_exit_code(tmp_path):
    root = tmp_path / "d"
    mk(root, "bad", "9 0.5 0.5 0.2 0.2\n")
    assert ds.main(["validate", str(root)]) == 1
