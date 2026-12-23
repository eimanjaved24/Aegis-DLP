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


def test_coco80_names_and_indices():
    from wcd.common import COCO80
    assert len(COCO80) == 80
    assert (COCO80[67], COCO80[65], COCO80[73], COCO80[66], COCO80[64], COCO80[63]) == \
           ("cell phone", "remote", "book", "keyboard", "mouse", "laptop")


def test_class_map_with_coco_targets(tmp_path):
    import yaml
    cm = tmp_path / "cm.yaml"
    cm.write_text(yaml.safe_dump({"targets": "coco80", "mapping": {0: "cell phone", 1: None, 2: "remote", 3: 73}}))
    m = ds.load_class_map(cm)
    assert m.mapping == {0: 67, 1: None, 2: 65, 3: 73}
    cm.write_text(yaml.safe_dump({"targets": "coco80", "mapping": {0: "phone"}}))     # "phone" is not a COCO name
    with pytest.raises(ValueError):
        ds.load_class_map(cm)
    cm.write_text(yaml.safe_dump({"targets": "coco80", "mapping": {0: 80}}))          # id out of range
    with pytest.raises(ValueError):
        ds.load_class_map(cm)


def test_shipped_class_maps_load():
    for name in ("own_to_coco", "openimages_to_coco", "oi_lookalikes_to_coco", "own_lookalikes_to_coco", "openimages", "coco"):
        ds.load_class_map(Path(__file__).resolve().parent.parent / "class_maps" / f"{name}.yaml")


def test_coco_pipeline_remap_validate_split_stats(tmp_path):
    import yaml
    src = tmp_path / "src"
    (src / "images").mkdir(parents=True); (src / "labels").mkdir(parents=True)
    for i in range(6):
        Image.new("RGB", (32, 32)).save(src / "images" / f"x{i}.jpg")
        (src / "labels" / f"x{i}.txt").write_text("0 0.5 0.5 0.3 0.3\n1 0.2 0.2 0.1 0.1\n" if i % 2 == 0 else "0 0.5 0.5 0.3 0.3\n")
    cm = tmp_path / "cm.yaml"
    cm.write_text(yaml.safe_dump({"targets": "coco80", "mapping": {0: "cell phone", 1: "remote"}}))
    rep = ds.remap(src, tmp_path / "coco", ds.load_class_map(cm))
    assert rep["written"] == 6
    assert ds.validate(tmp_path / "coco")["ok"] is False            # class 67 is out of range for the 2-class default
    assert ds.validate(tmp_path / "coco", n_classes=80)["ok"] is True
    ds.split(tmp_path / "coco", tmp_path / "ds", ratios=(0.5, 0.25, 0.25), seed=1, names=ds.NAME_SETS["coco80"])
    data = yaml.safe_load((tmp_path / "ds" / "data.yaml").read_text())
    assert len(data["names"]) == 80 and data["names"][67] == "cell phone"
    st = ds.stats(tmp_path / "ds", names=ds.NAME_SETS["coco80"])
    boxes = {}
    for split_stats in st.values():
        for k, v in split_stats["boxes"].items():
            boxes[k] = boxes.get(k, 0) + v
    assert boxes == {"cell phone": 6, "remote": 3}
