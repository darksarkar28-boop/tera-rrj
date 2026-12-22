#!/usr/bin/env python3
"""Local, bounded PDF page-range raster OCR using provisioned models."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from recognize import LANGUAGES, MAX_LANGUAGES, parse_pgm
from recognize_page import page, PAGE_TIMEOUT

MAX_PDF_BYTES = 16 * 1024 * 1024
MAX_DOCUMENT_PAGES = 1000
MAX_RANGE = 3
RASTER_SIDE = 1600
DOCUMENT_TIMEOUT = 180


def poppler(tool, args, pdf, limit, seconds):
    if seconds <= 0:
        raise ValueError("PDF deadline exceeded")
    # Anonymous bounded output avoids unbounded pipe reads and named raster files.
    with os.fdopen(os.memfd_create("rrj-pdf-output", os.MFD_CLOEXEC), "w+b") as out:
        process = subprocess.run(
            ["/usr/bin/prlimit", "--cpu=15:15", "--as=1073741824:1073741824",
             f"--fsize={limit}:{limit}", "--core=0:0", "--",
             "/usr/bin/" + tool, *args],
            input=pdf, stdout=out, stderr=subprocess.DEVNULL, timeout=min(seconds, 20),
            check=False, env={"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin"},
        )
        if process.returncode or out.tell() >= limit:
            raise ValueError("PDF inspection or rendering failed")
        out.seek(0)
        return out.read(limit)


def inspect(pdf, seconds):
    if not 8 <= len(pdf) <= MAX_PDF_BYTES or not pdf.startswith(b"%PDF-"):
        raise ValueError("invalid PDF or input limit exceeded")
    info = poppler("pdfinfo", ["-"], pdf, 128 * 1024, seconds)
    pages = re.findall(rb"^Pages:[ \t]+([1-9][0-9]{0,3})[ \t]*$", info, re.M)
    encrypted = re.findall(rb"^Encrypted:[ \t]+([^\r\n]+)$", info, re.M)
    if len(pages) != 1 or encrypted != [b"no"]:
        raise ValueError("unsupported or encrypted PDF")
    count = int(pages[0])
    if not 1 <= count <= MAX_DOCUMENT_PAGES:
        raise ValueError("document page limit exceeded")
    return count


def recognize_pdf(pdf, models, tessdata, languages, first, last, lexicon=None):
    if (not 1 <= len(languages) <= MAX_LANGUAGES or len(set(languages)) != len(languages)
            or not set(languages) <= LANGUAGES):
        raise ValueError("unsupported language hints")
    if not 1 <= first <= last <= MAX_DOCUMENT_PAGES or last - first + 1 > MAX_RANGE:
        raise ValueError("invalid page range")
    deadline = time.monotonic() + DOCUMENT_TIMEOUT
    count = inspect(pdf, deadline - time.monotonic())
    if last > count:
        raise ValueError("page range exceeds document")
    results = []
    for number in range(first, last + 1):
        image = poppler("pdftoppm", ["-f", str(number), "-l", str(number),
                       "-singlefile", "-scale-to", str(RASTER_SIDE), "-gray", "-"],
                       pdf, RASTER_SIDE * RASTER_SIDE + 128, deadline - time.monotonic())
        parse_pgm(image)
        _, dims, _, _ = image.split(b"\n", 3)
        if max(map(int, dims.split())) > RASTER_SIDE:
            raise ValueError("unexpected PDF raster dimensions")
        result = page(image, models, tessdata, languages,
                      timeout=min(PAGE_TIMEOUT, deadline - time.monotonic()), lexicon=lexicon)
        result["page_number"] = number
        results.append(result)
    if time.monotonic() > deadline:
        raise ValueError("PDF deadline exceeded")
    return {"page_count": count, "first_page": first, "last_page": last,
            "next_page": last + 1 if last < count else None,
            "coordinate_space": "rendered_page_pixels_top_left_xyxy",
            "pages": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--onnx-models", type=Path, required=True)
    parser.add_argument("--models", type=Path, required=True)
    parser.add_argument("--language", choices=sorted(LANGUAGES), action="append", required=True)
    parser.add_argument("--lexicon", type=Path)
    parser.add_argument("--first-page", type=int, default=1)
    parser.add_argument("--last-page", type=int, default=1)
    args = parser.parse_args()
    try:
        result = recognize_pdf(sys.stdin.buffer.read(MAX_PDF_BYTES + 1),
                               args.onnx_models, args.models, args.language,
                               args.first_page, args.last_page, args.lexicon)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except Exception:
        print("Local PDF OCR failed or exceeded supported limits.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
