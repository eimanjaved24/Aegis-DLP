# Dataset sources and licensing (phone / camera detection)

Status (12 Dec 2026): Open Images V7 photos were downloaded on 2026-11-28 (phones and cameras) and 2026-12-04 (look-alike negatives),
the author's own webcam photos were added from round 2 on, and three training rounds have been run (see `MODEL_CARD.md`).
Licence terms below were re-read on the live Open Images page on 2026-12-12; the dataset log at the bottom records what was used.

| Source | Relevant classes | License | Notes |
|---|---|---|---|
| COCO 2017 (used via the pretrained weights) | `cell phone` (no camera) | Annotations CC BY 4.0; images carry per-image Flickr licenses | Not downloaded: only the pretrained YOLOv8n weights, which were trained on it. |
| Open Images V7 | `Mobile phone`, `Camera`, plus look-alike negatives | Annotations CC BY 4.0 (Google LLC); images listed as CC BY 2.0 (Google makes no representations about each image: verify per image) | Used for the main training data. `Camera` is broad (photographers' cameras, camcorders). Please cite Kuznetsova et al., IJCV 2020. |
| Roboflow Universe projects ("phone", "camera", "camera lens") | varies | **Per project** (many CC BY 4.0, some restrictive) | Not used in the rounds described in the model card. If used later, check each project page, export YOLOv8 format **without augmentation**, re-split with `wcd.dataset split`. |
| Own webcam photos | phone (no camera photos) | Own work | Used from round 2 on. Kept local, never committed (they contain people and rooms). See "Domain gap" below. |

## Fit to our scenario
Public datasets are mostly phones/cameras photographed from a distance or held
by people, in varied scenes. Our deployment sees a **webcam's view of an office
worker**: a phone held up or lying on a desk, small, often at an angle, with a
monitor glare. Expect a domain gap, especially for **small objects** and
**desk scenes**. After training, measure on a held-out set of real webcam
frames, not just on the public test split.

**Domain gap fix:** photograph phones and look-alike objects with the same webcam
and label those frames yourself (done from round 2 on). Keep
these images local (they can show people); do not upload or commit them.

## Getting Open Images (FiftyOne, runs on your machine)
```powershell
pip install fiftyone
python fetch_openimages.py --out downloads\openimages --train 1500 --val 300
python fetch_openimages_negatives.py --out downloads\oi-negatives --count 300
```
The first command exports YOLO format with class order `Mobile phone`=0, `Camera`=1 (matches `class_maps/openimages.yaml`).
The second exports photos that show a look-alike (Remote control, Book, Tablet computer, Computer mouse, Calculator, Computer keyboard)
but no phone or camera, from the Open Images test split by default, with empty label files.
Each writes a `SOURCE.txt` with the date and license notes (positives 2026-11-28, negatives 2026-12-04).
Confirm the exported class order before remapping. Open Images annotation is not exhaustive, so a few negatives may contain an unboxed phone.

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

Own photos are labelled with `label_boxes.py`, put in a `images/train` + `labels/train` folder, and added to the training split with
`python -m wcd.dataset merge <own-folder> <dataset> --split train --repeat 3` (each photo is copied three times). Test photos are never merged.

## Dataset log
| Date | Source | Link | License as read on the page | Images used | Class map |
|---|---|---|---|---|---|
| 2026-11-28 | Open Images V7, train + validation, `Mobile phone` / `Camera` (FiftyOne) | https://storage.googleapis.com/openimages/web/factsfigures_v7.html | annotations CC BY 4.0; images listed CC BY 2.0, no per-image guarantee (read 2026-12-12; per-image licenses not checked) | 1,745 | class_maps/openimages.yaml |
| 2026-12-04 | Open Images V7, test split, look-alike objects with phone/camera images excluded (FiftyOne) | same page | same | 300 (empty labels) | n/a |
| from round 2 | Own webcam photos (laptop webcam, local only, not in git) | n/a | own work | 183 photos in the round-3 training set, each repeated 3 times (549 images); other own photos are kept out for testing | n/a |