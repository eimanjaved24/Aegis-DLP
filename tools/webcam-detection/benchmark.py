"""Benchmark an exported ONNX model on THIS machine (CPU).

Reports measured numbers only. With no --images it feeds random frames, which
measures latency/memory but says nothing about accuracy (detections will be
zero) - the report marks this explicitly.
"""
import argparse
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

import numpy as np
from PIL import Image

from wcd import reference as ref
from wcd.common import IMAGE_EXTS


def cpu_name() -> str:
    if platform.system() == "Windows":
        try:
            import winreg
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            return winreg.QueryValueEx(k, "ProcessorNameString")[0].strip()
        except OSError:
            pass
    return platform.processor() or platform.machine()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--manifest", help="model-manifest.json (default: next to the model)")
    ap.add_argument("--images", help="folder of real test images (enables detection stats)")
    ap.add_argument("--imgsz", type=int, default=None)
    ap.add_argument("--conf", type=float, default=0.25)
    ap.add_argument("--iou", type=float, default=0.45)
    ap.add_argument("--iterations", type=int, default=100)
    ap.add_argument("--warmup", type=int, default=10)
    ap.add_argument("--threads", type=int, default=2, help="ORT intra-op threads (agent should not hog the CPU)")
    ap.add_argument("--out", default="benchmark.json")
    a = ap.parse_args()

    import onnxruntime as ort
    import psutil

    model = Path(a.model)
    mpath = Path(a.manifest) if a.manifest else model.with_name("model-manifest.json")
    manifest = json.loads(mpath.read_text()) if mpath.is_file() else {}
    class_map = {int(k): v for k, v in manifest.get("output_class_map", {}).items()}
    imgsz = a.imgsz or manifest.get("imgsz", 640)

    proc = psutil.Process(os.getpid())
    rss_before = proc.memory_info().rss
    so = ort.SessionOptions()
    so.intra_op_num_threads = a.threads
    sess = ort.InferenceSession(str(model), so, providers=["CPUExecutionProvider"])
    in_name = sess.get_inputs()[0].name

    frames = []
    if a.images:
        for p in sorted(Path(a.images).rglob("*")):
            if p.suffix.lower() in IMAGE_EXTS:
                frames.append(np.asarray(Image.open(p).convert("RGB"))[:, :, ::-1].copy())
        if not frames:
            sys.exit(f"no images in {a.images}")
    else:
        rng = np.random.default_rng(0)
        frames = [rng.integers(0, 255, (480, 640, 3), dtype=np.uint8)]

    lat, pre, dets_per_frame, confs = [], [], [], []
    peak_rss = rss_before
    for i in range(a.warmup + a.iterations):
        f = frames[i % len(frames)]
        t0 = time.perf_counter()
        x, r, pad = ref.preprocess(f, imgsz)
        t1 = time.perf_counter()
        out = sess.run(None, {in_name: x})[0]
        dets = ref.decode(out, a.conf, a.iou, r, pad, f.shape[:2], class_ids=set(class_map) or None, compete=True)
        t2 = time.perf_counter()
        peak_rss = max(peak_rss, proc.memory_info().rss)
        if i >= a.warmup:
            pre.append((t1 - t0) * 1000)
            lat.append((t2 - t0) * 1000)
            dets_per_frame.append(len(dets))
            confs += [d["confidence"] for d in dets]
    mi = proc.memory_info()
    peak_rss = max(peak_rss, getattr(mi, "peak_wset", 0))
    s = sorted(lat)
    report = {
        "model": model.name, "model_size_mb": round(model.stat().st_size / 1e6, 2),
        "status": manifest.get("status", "unknown"),
        "imgsz": imgsz, "input_frames": "real images" if a.images else "SYNTHETIC random noise (latency only)",
        "frame_resolution": f"{frames[0].shape[1]}x{frames[0].shape[0]}",
        "iterations": a.iterations, "ort_threads": a.threads, "conf_threshold": a.conf,
        "latency_ms": {"mean": round(statistics.mean(lat), 1), "p50": round(s[len(s) // 2], 1),
                       "p95": round(s[int(len(s) * 0.95) - 1], 1), "max": round(s[-1], 1),
                       "of_which_preprocess_mean": round(statistics.mean(pre), 1)},
        "throughput_fps": round(1000 / statistics.mean(lat), 2),
        "memory_mb": {"rss_before_model": round(rss_before / 1e6), "peak_rss": round(peak_rss / 1e6),
                      "model_and_inference_delta": round((peak_rss - rss_before) / 1e6)},
        "detections": {"total": int(sum(dets_per_frame)), "frames_with_detection": sum(1 for d in dets_per_frame if d),
                       "mean_confidence": round(float(np.mean(confs)), 3) if confs else None},
        "hardware": {"cpu": cpu_name(), "logical_cores": os.cpu_count(),
                     "ram_gb": round(psutil.virtual_memory().total / 1e9, 1),
                     "os": platform.platform(), "python": platform.python_version(),
                     "onnxruntime": ort.__version__, "providers": sess.get_providers()},
    }
    Path(a.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
