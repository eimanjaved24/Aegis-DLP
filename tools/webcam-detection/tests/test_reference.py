import numpy as np
import pytest

from wcd import reference as ref


def make_output(dets, nc=2, n=8400):
    """dets: list of (cx, cy, w, h, class, score) in letterboxed 640 space."""
    out = np.zeros((1, 4 + nc, n), np.float32)
    for i, (cx, cy, w, h, c, s) in enumerate(dets):
        out[0, :4, i] = (cx, cy, w, h)
        out[0, 4 + c, i] = s
    return out


def test_preprocess_letterbox_geometry():
    frame = np.zeros((480, 640, 3), np.uint8)  # 4:3
    x, r, (px, py) = ref.preprocess(frame, 640)
    assert x.shape == (1, 3, 640, 640) and x.dtype == np.float32
    assert r == 1.0 and (px, py) == (0, 80)
    assert np.isclose(x[0, 0, 0, 0], 114 / 255)      # padding
    assert np.isclose(x[0, 0, 320, 320], 0.0)         # image area


def test_preprocess_swaps_bgr_to_rgb():
    frame = np.zeros((64, 64, 3), np.uint8)
    frame[..., 0] = 255  # blue in BGR
    x, *_ = ref.preprocess(frame, 64)
    assert x[0, 2].min() == 1.0 and x[0, 0].max() == 0.0


@pytest.mark.parametrize("bad", [np.zeros((10, 10), np.uint8),
                                 np.zeros((10, 10, 3), np.float32),
                                 np.zeros((0, 10, 3), np.uint8)])
def test_preprocess_rejects_invalid(bad):
    with pytest.raises(ValueError):
        ref.preprocess(bad)


def test_decode_threshold_nms_and_mapping_back():
    frame_hw = (480, 640)
    _, r, pad = ref.preprocess(np.zeros((*frame_hw, 3), np.uint8), 640)
    out = make_output([
        (320, 320, 100, 100, 0, 0.90),   # phone
        (322, 322, 100, 100, 0, 0.60),   # duplicate -> suppressed
        (100, 200, 50, 50, 1, 0.30),     # camera, below threshold
        (500, 300, 60, 60, 1, 0.80),     # camera
    ])
    dets = ref.decode(out, 0.5, 0.45, r, pad, frame_hw)
    assert [(d["class_id"], round(d["confidence"], 2)) for d in dets] == [(0, 0.9), (1, 0.8)]
    x1, y1, x2, y2 = dets[0]["box"]
    assert (x1, x2) == (270.0, 370.0) and (y1, y2) == (190.0, 290.0)  # pad_y=80 removed


def test_decode_scale_and_clip():
    out = make_output([(10, 10, 100, 100, 0, 0.9)])  # runs off the top-left of the image
    dets = ref.decode(out, 0.5, 0.45, 0.5, (0, 0), (100, 100))
    x1, y1, x2, y2 = dets[0]["box"]
    assert (x1, y1, x2, y2) == (0.0, 0.0, 100.0, 100.0)  # clipped to a 100x100 frame


def test_decode_class_filter_and_empty():
    out = make_output([(320, 320, 100, 100, 1, 0.9)])
    assert ref.decode(out, 0.5, 0.45, 1.0, (0, 0), (640, 640), class_ids={0}) == []
    assert ref.decode(np.zeros((1, 6, 8400), np.float32), 0.25, 0.45, 1.0, (0, 0), (640, 640)) == []


def test_decode_rejects_bad_shape():
    with pytest.raises(ValueError):
        ref.decode(np.zeros((1, 8400, 6), np.float32), 0.5, 0.45, 1.0, (0, 0), (640, 640))


def test_decode_class_filter_scores_only_wanted_classes():
    # model says class 1 (0.60) beats class 0 (0.40) on the same anchor;
    # with a filter on class 0 it must still be reported as class 0 @ 0.40
    out = np.zeros((1, 6, 100), np.float32)
    out[0, :4, 0] = (320, 320, 100, 100)
    out[0, 4, 0], out[0, 5, 0] = 0.40, 0.60
    dets = ref.decode(out, 0.3, 0.45, 1.0, (0, 0), (640, 640), class_ids={0})
    assert [(d["class_id"], round(d["confidence"], 2)) for d in dets] == [(0, 0.4)]


def test_preprocess_downscale_by_two_matches_csharp_expectation():
    # blue channel = column index; a 2x bilinear downscale maps dst x to src 2x + 0.5
    h, w = 144, 256
    frame = np.zeros((h, w, 3), np.uint8)
    frame[:, :, 0] = np.arange(w, dtype=np.uint8)[None, :]
    x, r, (px, py) = ref.preprocess(frame, 128)
    assert r == 0.5 and (px, py) == (0, 28)
    for col in (0, 5, 64, 127):
        assert np.isclose(x[0, 2, 28 + 10, col], (2 * col + 0.5) / 255, atol=1e-5)


def test_decode_compete_lets_a_lookalike_class_win():
    # same anchor: class 1 ("remote") 0.60 beats class 0 ("phone") 0.40
    out = np.zeros((1, 7, 100), np.float32)
    out[0, :4, 0] = (320, 320, 100, 100)
    out[0, 4, 0], out[0, 5, 0] = 0.40, 0.60
    kw = dict(conf_thres=0.3, iou_thres=0.45, ratio=1.0, pad=(0, 0), orig_hw=(640, 640), class_ids={0})
    assert len(ref.decode(out, **kw)) == 1                       # default: only wanted classes are scored
    assert ref.decode(out, compete=True, **kw) == []             # competing: the look-alike wins, no phone
    out[0, 4, 0], out[0, 5, 0] = 0.70, 0.60
    assert len(ref.decode(out, compete=True, **kw)) == 1         # phone wins -> kept
