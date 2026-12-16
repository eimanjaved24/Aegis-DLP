"""Draw boxes on your own photos and save YOLO labels. Runs locally (Tkinter, no cloud, nothing uploaded).

  python label_boxes.py --folder G:\\webcam-tests --out work\\own-labeled

For every photo: drag with the left mouse button to draw a box around each phone/camera, then Enter to save.
Keys:  p = phone (default)   c = camera   (or 1-9 = the Nth class of --classes)   u = undo last box
       e = mark the photo as EMPTY (no phone/camera)
       Enter/Space = save and next   s = skip   q = quit (progress is kept; run again to continue)
--classes lets you label other things, e.g. look-alikes:  --classes remote book   (keys 1 and 2).
Boxes should hug the whole device. Photos already labelled in --out are skipped. Saved copies are
EXIF-rotated so the pixels and the labels always match. NOT tested on a real display by its author:
report anything odd (the maths is unit-tested in tests/test_labeling_merge.py).
"""
import argparse
import sys
from pathlib import Path

from PIL import Image, ImageOps

from wcd.common import CLASSES, IMAGE_EXTS
from wcd.labeling import labels_text

COLORS = ["#00c800", "#ff8c00", "#00a0ff", "#d040ff", "#ffd400", "#ff4040"]  # cycled per class


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--folder", required=True, help="photos to label (e.g. G:\\webcam-tests)")
    ap.add_argument("--out", default="work/own-labeled")
    ap.add_argument("--classes", nargs="+", default=list(CLASSES), help="class names, in id order (default: phone camera)")
    a = ap.parse_args()
    classes = a.classes

    out = Path(a.out)
    (out / "images").mkdir(parents=True, exist_ok=True)
    (out / "labels").mkdir(parents=True, exist_ok=True)
    todo = [p for p in sorted(Path(a.folder).iterdir())
            if p.suffix.lower() in IMAGE_EXTS and not (out / "labels" / f"{p.stem}.txt").exists()]
    if not todo:
        print("nothing to label (all photos already have labels in", out, ")")
        return 0

    import tkinter as tk
    from PIL import ImageTk

    root = tk.Tk()
    root.title("Aegis-DLP labeler")
    max_w = min(1200, root.winfo_screenwidth() - 80)
    max_h = max(400, root.winfo_screenheight() - 190)
    status = tk.Label(root, text="", anchor="w", font=("Segoe UI", 10))
    status.pack(fill="x")
    canvas = tk.Canvas(root, width=max_w, height=max_h, bg="#222", highlightthickness=0, cursor="cross")
    canvas.pack()

    st = {"i": 0, "img": None, "scale": 1.0, "boxes": [], "cls": 0, "drag": None, "photo": None, "drawn": 0}

    def redraw():
        if st["i"] >= len(todo):
            return
        canvas.delete("box")
        for cls, (x1, y1, x2, y2) in st["boxes"]:
            canvas.create_rectangle(x1, y1, x2, y2, outline=COLORS[cls % len(COLORS)], width=3, tags="box")
            canvas.create_text(x1 + 4, y1 + 2, anchor="nw", text=classes[cls], fill=COLORS[cls % len(COLORS)], tags="box")
        p = todo[st["i"]]
        legend = "  ".join(f"{i + 1}={n}" for i, n in enumerate(classes))
        status.config(text=f"[{st['i'] + 1}/{len(todo)}] {p.name}   class: {classes[st['cls']]}   "
                           f"boxes: {len(st['boxes'])}   | drag=box  {legend}  u=undo  e=empty  Enter=save  s=skip  q=quit")

    def load():
        p = todo[st["i"]]
        img = ImageOps.exif_transpose(Image.open(p)).convert("RGB")
        st["img"], st["boxes"], st["drag"] = img, [], None
        st["scale"] = min(max_w / img.width, max_h / img.height, 1.0)
        shown = img.resize((max(1, round(img.width * st["scale"])), max(1, round(img.height * st["scale"]))))
        st["photo"] = ImageTk.PhotoImage(shown)
        canvas.delete("all")
        canvas.create_image(0, 0, anchor="nw", image=st["photo"])
        redraw()

    def advance():
        st["i"] += 1
        if st["i"] >= len(todo):
            status.config(text="All done. You can close this window.")
            root.after(800, root.destroy)
            return
        load()

    def save(empty=False):
        p, img = todo[st["i"]], st["img"]
        text = "" if empty else labels_text(st["boxes"], st["scale"], img.width, img.height)
        if not empty and not text:
            status.config(text="Draw at least one box, or press e if the photo has no phone/camera.")
            return
        img.save(out / "images" / f"{p.stem}.jpg", quality=95)
        (out / "labels" / f"{p.stem}.txt").write_text(text, encoding="utf-8")
        advance()

    def on_press(e):
        if st["i"] >= len(todo):
            return
        st["drag"] = [e.x, e.y, e.x, e.y]

    def on_move(e):
        if st["drag"]:
            st["drag"][2:] = [e.x, e.y]
            canvas.delete("rubber")
            canvas.create_rectangle(*st["drag"], outline=COLORS[st["cls"] % len(COLORS)], width=2, dash=(4, 2), tags="rubber")

    def on_release(e):
        if st["drag"]:
            st["drag"][2:] = [e.x, e.y]
            x1, y1, x2, y2 = st["drag"]
            canvas.delete("rubber")
            if abs(x2 - x1) > 6 and abs(y2 - y1) > 6:
                st["boxes"].append((st["cls"], (x1, y1, x2, y2)))
            st["drag"] = None
            redraw()

    def on_key(e):
        if st["i"] >= len(todo):
            return  # finished: the window is about to close, ignore stray keys
        k = e.keysym.lower()
        if k == "p" and len(classes) >= 1:
            st["cls"] = 0
        elif k == "c" and len(classes) >= 2:
            st["cls"] = 1
        elif k.isdigit() and 1 <= int(k) <= len(classes):
            st["cls"] = int(k) - 1
        elif k == "u" and st["boxes"]:
            st["boxes"].pop()
        elif k in ("return", "space"):
            return save()
        elif k == "e":
            if st["boxes"]:
                status.config(text="This photo has boxes; press u to undo them first if it is really empty.")
                return
            return save(empty=True)
        elif k == "s":
            return advance()
        elif k == "q":
            root.destroy()
            return
        redraw()

    canvas.bind("<ButtonPress-1>", on_press)
    canvas.bind("<B1-Motion>", on_move)
    canvas.bind("<ButtonRelease-1>", on_release)
    root.bind("<Key>", on_key)
    root.focus_force()
    load()
    root.mainloop()
    print(f"labels so far: {len(list((out / 'labels').glob('*.txt')))} in {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
