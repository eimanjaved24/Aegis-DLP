from pathlib import Path

import pytest
from PIL import Image

from wcd import dataset as ds
from wcd.labeling import canvas_box_to_yolo, labels_text


def test_canvas_box_to_yolo_scales_and_normalises():
    # image 1000x800 shown at 0.5: canvas (100,100)-(300,200) = image (200,200)-(600,400)
    xc, yc, w, h = canvas_box_to_yolo((100, 100, 300, 200), 0.5, 1000, 800)
    assert (round(xc, 6), round(yc, 6), round(w, 6), round(h, 6)) == (0.4, 0.375, 0.4, 0.25)


def test_corners_in_any_order_and_clipping():
    a = canvas_box_to_yolo((300, 200, 100, 100), 0.5, 1000, 800)
    b = canvas_box_to_yolo((100, 100, 300, 200), 0.5, 1000, 800)
    assert a == b
    xc, yc, w, h = canvas_box_to_yolo((-50, -50, 600, 500), 0.5, 1000, 800)   # runs off the top-left
    assert xc - w / 2 >= 0 and yc - h / 2 >= 0 and xc + w / 2 <= 1 and yc + h / 2 <= 1


def test_tiny_drag_is_ignored():
    assert canvas_box_to_yolo((10, 10, 12, 13), 1.0, 640, 480) is None
    assert labels_text([(0, (10, 10, 12, 13))], 1.0, 640, 480) == ""


def test_labels_text_round_trips_through_the_validator():
    from wcd.common import parse_label_text
    text = labels_text([(0, (50, 60, 400, 300)), (1, (420, 100, 600, 200))], 1.0, 640, 480)
    boxes, errs = parse_label_text(text, 2)
    assert not errs and [b.cls for b in boxes] == [0, 1]


def _split_dir(root: Path, names):
    (root / "images" / "train").mkdir(parents=True)
    (root / "labels" / "train").mkdir(parents=True)
    for n in names:
        Image.new("RGB", (32, 32)).save(root / "images" / "train" / f"{n}.jpg")
        (root / "labels" / "train" / f"{n}.txt").write_text("0 0.5 0.5 0.2 0.2\n")


def test_merge_copies_pairs_and_refuses_collisions(tmp_path):
    _split_dir(tmp_path / "own", ["a", "b"])
    _split_dir(tmp_path / "main", ["x"])
    rep = ds.merge(tmp_path / "own", tmp_path / "main")
    assert rep["merged"] == 2
    assert len(list((tmp_path / "main/images/train").iterdir())) == 3
    with pytest.raises(FileExistsError):
        ds.merge(tmp_path / "own", tmp_path / "main")      # same names again


def test_merge_skips_images_without_labels(tmp_path):
    _split_dir(tmp_path / "own", ["a"])
    (tmp_path / "own/labels/train/a.txt").unlink()
    rep = ds.merge(tmp_path / "own", tmp_path / "main")
    assert rep == {"merged": 0, "skipped_no_label": 1}


def test_split_reports_which_groups_went_where(tmp_path):
    src = tmp_path / "src"
    (src / "images").mkdir(parents=True); (src / "labels").mkdir(parents=True)
    for g in ("pink", "teal", "iphone", "remote", "book"):
        for i in range(4):
            Image.new("RGB", (16, 16)).save(src / "images" / f"phone_{g}_{i}.jpg")
            (src / "labels" / f"phone_{g}_{i}.txt").write_text("0 0.5 0.5 0.2 0.2\n")
    rep = ds.split(src, tmp_path / "out", ratios=(0.6, 0.0, 0.4), seed=7, group_regex=r"^phone_([A-Za-z0-9]+)_")
    assert "val" not in rep["groups_per_split"]
    all_groups = sum(rep["groups_per_split"].values(), [])
    assert sorted(all_groups) == ["book", "iphone", "pink", "remote", "teal"]    # each group in exactly one split


def test_split_hold_out_forces_whole_groups_into_test(tmp_path):
    src = tmp_path / "src"
    (src / "images").mkdir(parents=True); (src / "labels").mkdir(parents=True)
    for g, n in (("teal", 3), ("remote", 2), ("pink", 4), ("iphone", 4), ("book", 3)):
        for i in range(n):
            Image.new("RGB", (16, 16)).save(src / "images" / f"phone_{g}_{i}.jpg")
            (src / "labels" / f"phone_{g}_{i}.txt").write_text("0 0.5 0.5 0.2 0.2\n")
    rep = ds.split(src, tmp_path / "out", ratios=(0.7, 0.0, 0.3), seed=1,
                   group_regex=r"^phone_([A-Za-z0-9]+)_", hold_out=["teal", "remote"])
    assert rep["groups_per_split"]["test"] == ["remote", "teal"]
    assert rep["images"] == {"train": 11, "val": 0, "test": 5}
    assert rep["images_per_group"]["teal"] == 3
    with pytest.raises(ValueError):
        ds.split(src, tmp_path / "out2", group_regex=r"^phone_([A-Za-z0-9]+)_", hold_out=["nope"])


def test_merge_repeat_adds_renamed_copies(tmp_path):
    _split_dir(tmp_path / "own", ["a"])
    rep = ds.merge(tmp_path / "own", tmp_path / "main", repeat=3)
    assert rep["merged"] == 3
    names = sorted(p.name for p in (tmp_path / "main/images/train").iterdir())
    assert names == ["a-r1.jpg", "a-r2.jpg", "a.jpg"]
    assert (tmp_path / "main/labels/train/a-r2.txt").is_file()
    with pytest.raises(ValueError):
        ds.merge(tmp_path / "own", tmp_path / "main2", repeat=0)
