#!/usr/bin/env python3
"""Bounded CPU extraction of a regular, solid-color vertical bar chart from RGB pixels."""
import argparse
from contextlib import ExitStack
import csv
from decimal import Decimal
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

MODEL_SHA256 = "7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2"
MAX_PIXELS = 2_000_000
MAX_BYTES = 3 * MAX_PIXELS + 64
WHITE = b"\xff\xff\xff"
BLACK = b"\0\0\0"


class Raster:
    def __init__(self, data):
        match = re.match(rb"P6\n([1-9][0-9]{0,3}) ([1-9][0-9]{0,3})\n255\n", data)
        if not match:
            raise ValueError("canonical P6 RGB raster required")
        self.w, self.h = map(int, match.groups())
        self.data = data[match.end():]
        if (not 160 <= self.w <= 2400 or not 160 <= self.h <= 2400
                or self.w * self.h > MAX_PIXELS or len(self.data) != 3 * self.w * self.h):
            raise ValueError("invalid raster dimensions")

    def pixel(self, x, y):
        i = 3 * (y * self.w + x)
        return self.data[i:i + 3]

    def gray_crop(self, box):
        x0, y0, x1, y1 = box
        if not (0 <= x0 < x1 <= self.w and 0 <= y0 < y1 <= self.h):
            raise ValueError("invalid OCR crop")
        # Canonical grayscale, white border improves single-word recognition.
        w, h = x1 - x0 + 16, y1 - y0 + 16
        if w * h > 100_000:
            raise ValueError("OCR crop too large")
        out = bytearray(b"\xff" * (w * h))
        for y in range(y0, y1):
            for x in range(x0, x1):
                p = self.pixel(x, y)
                out[(y - y0 + 8) * w + x - x0 + 8] = (299*p[0]+587*p[1]+114*p[2]) // 1000
        return f"P5\n{w} {h}\n255\n".encode() + out


def runs(indices):
    result = []
    for i in indices:
        if result and i == result[-1][1]:
            result[-1] = (result[-1][0], i + 1)
        else:
            result.append((i, i + 1))
    return result


def axes(image):
    # Require a unique continuous black baseline and left axis. This deliberately
    # excludes grid lines, axes with multiple strokes, and non-Cartesian charts.
    hlines, vlines = [], []
    for y in range(image.h):
        for a, b in runs(x for x in range(image.w) if image.pixel(x, y) == BLACK):
            if b - a >= max(100, image.w // 3):
                hlines.append((y, a, b))
    for x in range(image.w):
        for a, b in runs(y for y in range(image.h) if image.pixel(x, y) == BLACK):
            if b - a >= max(80, image.h // 3):
                vlines.append((x, a, b))
    if len(hlines) != 1 or len(vlines) != 1:
        raise ValueError("missing or ambiguous Cartesian axes")
    baseline, left, right = hlines[0]
    x, top, bottom = vlines[0]
    if not (left <= x <= left + 12 and bottom == baseline + 1 and right - x >= 100
            and x >= 45 and top >= 12 and image.h - baseline >= 28):
        raise ValueError("axes or label margins unsupported")
    return x, top, right, baseline


def bar_boxes(image, plot):
    x0, top, right, baseline = plot
    # Every interior colored pixel must be part of an exactly solid rectangle.
    # Additional colors, patterns, stray marks, floating bars or stacked bars fail.
    columns = []
    color = None
    for x in range(x0 + 1, right):
        ys = []
        for y in range(top, baseline):
            p = image.pixel(x, y)
            if p == WHITE:
                continue
            if max(p) - min(p) < 40 or min(p) > 220:
                raise ValueError("non-bar mark in plot interior")
            if color is None:
                color = p
            if p != color:
                raise ValueError("multiple colors or non-solid bars")
            ys.append(y)
        if ys:
            if ys[-1] != baseline - 1 or len(ys) != baseline - ys[0]:
                raise ValueError("floating or non-rectangular bar")
            columns.append((x, ys[0]))
    groups = runs(x for x, _ in columns)
    if not 2 <= len(groups) <= 16:
        raise ValueError("unsupported number of visible nonzero bars")
    heights = dict(columns)
    boxes = []
    for left, right in groups:
        y = heights[left]
        if right-left < 5 or baseline-y < 3 or any(heights[x] != y for x in range(left, right)):
            raise ValueError("irregular bar shape")
        boxes.append([left, y, right, baseline])
    widths = [b[2] - b[0] for b in boxes]
    centers = [(b[0] + b[2]) / 2 for b in boxes]
    gaps = [b-a for a, b in zip(centers, centers[1:])]
    if max(widths)-min(widths) > 2 or max(gaps)-min(gaps) > 3 or min(gaps) < max(widths)+8:
        raise ValueError("grouped or irregularly spaced bars")
    return boxes


def model_directory(path, resources):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        st = os.fstat(source.fileno())
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= 16*1024*1024:
            raise ValueError("invalid traineddata")
        data = source.read(16*1024*1024 + 1)
    if len(data) != st.st_size or hashlib.sha256(data).hexdigest() != MODEL_SHA256:
        raise ValueError("model digest mismatch")
    if not hasattr(fcntl, "F_ADD_SEALS"):
        raise ValueError("Linux model sealing is unavailable")
    fd = os.memfd_create("rrj-chart-language", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    model = resources.enter_context(os.fdopen(fd, "w+b"))
    model.write(data)
    model.flush()
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW
                | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    directory = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="rrj-chart-model-")))
    (directory / "eng.traineddata").symlink_to(f"/proc/self/fd/{fd}")
    return directory, fd


def ocr(image, box, model, deadline, expected_center=None):
    directory, fd = model
    seconds = min(5, deadline - time.monotonic())
    if seconds <= 0:
        raise ValueError("chart extraction deadline")
    with os.fdopen(os.memfd_create("rrj-chart-ocr", os.MFD_CLOEXEC), "w+b") as out:
        response = subprocess.run(
            ["/usr/bin/prlimit", "--cpu=5:5", "--as=1073741824:1073741824",
             "--fsize=8192:8192", "--core=0:0", "--", "/usr/bin/tesseract",
             "stdin", "stdout", "--tessdata-dir", str(directory), "-l", "eng",
             "--oem", "1", "--psm", "7", "--dpi", "150", "-c", "tessedit_create_tsv=1"],
            input=image.gray_crop(box), stdout=out, stderr=subprocess.DEVNULL,
            pass_fds=(fd,), timeout=seconds,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "OMP_THREAD_LIMIT": "1",
                 "TMPDIR": str(directory)}, check=False)
        if response.returncode != 0 or out.tell() >= 8192:
            raise ValueError("OCR failed")
        out.seek(0)
        words = [r for r in csv.DictReader(io.StringIO(out.read().decode()), delimiter="\t")
                 if r.get("level") == "5" and r.get("text", "").strip()]
    if not words or any(float(r["conf"]) < 65 for r in words):
        raise ValueError("uncertain OCR label")
    if expected_center is not None:
        # Ensure a token actually belongs to the bar below which it was read.
        # The crop has an eight-pixel white border.
        if len(words) != 1:
            raise ValueError("multiple category tokens in one bar cell")
        r = words[0]
        measured_center = box[0] - 8 + int(r["left"]) + int(r["width"])/2
        if abs(measured_center-expected_center) > 10:
            raise ValueError("category is not centered below bar")
    return " ".join(r["text"].strip() for r in words)


def calibrate(ticks):
    if not 3 <= len(ticks) <= 16:
        raise ValueError("at least three recognized ticks required")
    ys = [y for y, _ in ticks]
    vals = [v for _, v in ticks]
    if any(a <= b for a, b in zip(vals, vals[1:])) or min(b-a for a,b in zip(ys,ys[1:])) < 20:
        raise ValueError("non-monotonic or crowded ticks")
    slope = (vals[-1] - vals[0]) / Decimal(ys[-1] - ys[0])
    intercept = vals[0] - slope * ys[0]
    residual = max(abs(v - (intercept + slope*y)) for y, v in ticks)
    if residual > abs(slope)*Decimal("1.5"):
        raise ValueError("nonlinear or inconsistent numeric axis")
    return slope, intercept, residual


def extract(data, model_path):
    deadline = time.monotonic() + 45
    image = Raster(data)
    plot = axes(image)
    x, top, right, baseline = plot
    boxes = bar_boxes(image, plot)
    # Find tick strokes directly adjacent to the axis, including the baseline tick.
    strokes = runs(y for y in range(top, baseline + 1)
                   if all(image.pixel(px, y) == BLACK for px in range(x-6, x)))
    if any(b-a > 2 for a,b in strokes):
        raise ValueError("unsupported tick geometry")
    ticks_y = [(a+b-1)//2 for a,b in strokes]
    if not 3 <= len(ticks_y) <= 16 or ticks_y[0] != top or ticks_y[-1] != baseline:
        raise ValueError("missing endpoint ticks")
    with ExitStack() as resources:
        model = model_directory(model_path, resources)
        ticks = []
        for i, y in enumerate(ticks_y):
            ymin = (ticks_y[i-1]+y)//2 + 1 if i else max(0, y-24)
            ymax = (ticks_y[i+1]+y)//2 + 1 if i+1 < len(ticks_y) else min(image.h, y+25)
            label = ocr(image, (0, ymin, x-8, ymax), model, deadline)
            if not re.fullmatch(r"-?(?:0|[1-9][0-9]{0,8})(?:\.[0-9]{1,4})?", label):
                raise ValueError("unsupported numeric tick label")
            ticks.append((y, Decimal(label)))
        slope, intercept, residual = calibrate(ticks)
        centers = [(b[0]+b[2])//2 for b in boxes]
        # Each category must have its own label; no inferred labels/zero values.
        rows = []
        for i, b in enumerate(boxes):
            left = (centers[i-1]+centers[i])//2 if i else x+1
            end = (centers[i+1]+centers[i])//2 if i+1 < len(boxes) else right
            label_box = [left, baseline+2, end, min(image.h, baseline+55)]
            label = ocr(image, label_box, model, deadline, expected_center=centers[i])
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,47}", label):
                raise ValueError("unsupported category label")
            value = intercept + slope*b[1]
            uncertainty = abs(slope)*Decimal("1.5") + residual
            rows.append({"label": label, "value": float(value), "pixel_uncertainty": float(uncertainty),
                         "bar_bbox": b, "label_bbox": label_box})
    if len({row["label"] for row in rows}) != len(rows):
        raise ValueError("ambiguous repeated categories")
    table = io.StringIO()
    writer = csv.writer(table, lineterminator="\n")
    writer.writerow(["label", "value", "pixel_uncertainty"])
    for row in rows:
        writer.writerow([row["label"], row["value"], row["pixel_uncertainty"]])
    return {"chart_type": "single_series_vertical_bar", "confidence_mode": "pixel_estimate",
            "requires_review": True, "numeric_axis_accuracy": None, "axis_accuracy_sla_met": False,
            "model_sha256": MODEL_SHA256, "raster_sha256": hashlib.sha256(data).hexdigest(),
            "raster_size": [image.w, image.h], "plot_bbox": [x, top, right, baseline],
            "ticks": [{"y": y, "value": float(v)} for y,v in ticks], "rows": rows,
            "csv_table": table.getvalue()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    args = parser.parse_args()
    try:
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("input too large")
        result = extract(data, args.model)
        print(json.dumps(result, allow_nan=False))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        print("Unsupported or ambiguous chart, or verified OCR unavailable.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
