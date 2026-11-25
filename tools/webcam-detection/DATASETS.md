# Dataset sources and licensing (phone / camera detection)

Status: **nothing has been downloaded or trained yet.** These are candidates to
evaluate. License details below are from general knowledge and MUST be
re-checked on the live pages at download time; record what you used in the
table at the bottom.

| Source | Relevant classes | License (verify) | Notes |
|---|---|---|---|
| COCO 2017 (used via the pretrained weights) | `cell phone` (no camera) | Annotations CC BY 4.0; images carry per-image Flickr licenses | Not downloaded: only the pretrained YOLOv8n weights, which were trained on it. |
| Open Images V7 | `Mobile phone`, `Camera` | Annotations CC BY 4.0; images listed as CC BY 2.0 (Google gives no guarantee, check per image) | Best first source for a camera class. `Camera` is broad (photographers' cameras, camcorders). |
| Roboflow Universe projects ("phone", "camera", "camera lens") | varies | **Per project** (many CC BY 4.0, some restrictive) | Check each project page. Export YOLOv8 format **without augmentation**, re-split with `wcd.dataset split`. |
| Your own webcam captures (recommended) | phone, camera | Yours | See "Domain gap" below. |

## Fit to our scenario
Public datasets are mostly phones/cameras photographed from a distance or held
by people, in varied scenes. Our deployment sees a **webcam's view of an office
worker**: a phone held up or lying on a desk, small, often at an angle, with a
monitor glare. Expect a domain gap, especially for **small objects** and
**desk scenes**. After training, measure on a held-out set of real webcam
frames, not just on the public test split.

**Domain gap fix:** have teammates (with consent) photograph themselves with
a phone/camera at their own desks and label those frames themselves. Keep
these images local (they are people's faces); do not upload or commit them.

## Getting Open Images (FiftyOne, runs on your machine)
```python
import fiftyone.zoo as foz
ds = foz.load_zoo_dataset("open-images-v7", split="train",
        label_types=["detections"], classes=["Mobile phone", "Camera"],
        max_samples=3000)
ds.export(export_dir="downloads/openimages", dataset_type=fiftyone.types.YOLOv5Dataset,
          label_field="ground_truth", classes=["Mobile phone", "Camera"])
```
(`pip install fiftyone`; add `import fiftyone`.) Repeat for `split="validation"`
if you want its own images; we re-split everything anyway. Confirm the exported
class order matches `class_maps/openimages.yaml`.

## Pipeline
```
python -m wcd.dataset organize downloads/openimages work/organized --prefix oiv7
python -m wcd.dataset organize downloads/roboflow-x  work/organized --prefix rf-x
python -m wcd.dataset remap    work/organized work/remapped --class-map class_maps/openimages.yaml
python -m wcd.dataset validate work/remapped
python -m wcd.dataset split    work/remapped work/dataset --seed 42
python -m wcd.dataset stats    work/dataset
```
`remap` takes one class map per run, so remap each source separately (organize
into per-source folders, remap, then merge before `validate`/`split`).

## Dataset log (fill in)
| Date | Source | Link | License as read on the page | Images used | Class map |
|---|---|---|---|---|---|
| | | | | | |
