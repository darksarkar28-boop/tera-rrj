#!/usr/bin/env python3
"""Adapt bounded digital or scanned PDF table regions to rebuild-table JSON on Linux."""
import argparse
from bisect import bisect_right
import json
import math
import os
import re
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

INPUT_BYTES = 16 * 1024 * 1024
XML_BYTES = 2 * 1024 * 1024
REQUEST_BYTES = 512 * 1024
PAGES = 128
WORDS = 20_000
ROW_TOLERANCE = 2.0
MIN_GUTTER = 6.0
OCR_PAGES = 8
OCR_DPI = 216
OCR_IMAGE_BYTES = 24 * 1024 * 1024
OCR_TEXT_BYTES = 2 * 1024 * 1024
OCR_DEADLINE = 55
OCR_MIN_CONFIDENCE = 60.0
OCR_ROW_TOLERANCE = 4.0
NS = "{http://www.w3.org/1999/xhtml}"


def capture(command, data, limit, timeout, cpu=5):
    # Anonymous Linux file descriptor: no named temporary files or persistent output.
    if timeout <= 0:
        raise ValueError("PDF extraction deadline exceeded")
    with os.fdopen(os.memfd_create("rrj-table-output", os.MFD_CLOEXEC), "w+b") as output:
        proc = subprocess.run(
            ["/usr/bin/prlimit", f"--cpu={cpu}:{cpu}", "--as=536870912:536870912",
             f"--fsize={limit}:{limit}", "--", *command],
            input=data, stdout=output, stderr=subprocess.DEVNULL, timeout=timeout,
            check=False, env={**os.environ, "OMP_THREAD_LIMIT": "1"},
        )
        if proc.returncode or output.tell() >= limit:
            raise ValueError("PDF extraction failed or exceeded its budget")
        output.seek(0)
        return output.read(limit + 1)


def extract_xml(pdf):
    if len(pdf) > INPUT_BYTES:
        raise ValueError("PDF input limit exceeded")
    data = capture(
        ["/usr/bin/pdftotext", "-f", "1", "-l", str(PAGES + 1),
         "-bbox", "-enc", "UTF-8", "-", "-"], pdf, XML_BYTES, 8,
    )
    if b"<!ENTITY" in data or len(data) > XML_BYTES:
        raise ValueError("unsupported PDF extractor output")
    return ET.fromstring(data)


def ocr_xml(pdf):
    """Produce the same normalized word geometry from image-only PDF pages."""
    if len(pdf) > INPUT_BYTES:
        raise ValueError("PDF input limit exceeded")
    deadline = time.monotonic() + OCR_DEADLINE

    def remaining():
        return min(12, deadline - time.monotonic())

    info = capture(["/usr/bin/pdfinfo", "-"], pdf, 65_536, remaining())
    count = re.findall(rb"^Pages:\s+([1-9][0-9]*)\s*$", info, re.MULTILINE)
    if len(count) != 1 or not 0 < int(count[0]) <= OCR_PAGES:
        raise ValueError("unsupported OCR page count")

    root = ET.Element("ocr")
    scale = OCR_DPI / 72
    remaining_words = WORDS
    remaining_text = OCR_TEXT_BYTES
    for number in range(1, int(count[0]) + 1):
        image = capture(
            ["/usr/bin/pdftoppm", "-r", str(OCR_DPI), "-f", str(number),
             "-l", str(number), "-singlefile", "-"],
            pdf, OCR_IMAGE_BYTES, remaining(),
        )
        magic, dims, depth, pixels = image.split(b"\n", 3)
        width, height = map(int, dims.split())
        if (magic != b"P6" or depth != b"255" or width <= 0 or height <= 0
                or width * height * 3 != len(pixels)):
            raise ValueError("unexpected page raster")
        # Drop the split pixel copy before invoking OCR.
        del pixels
        del dims
        raw = capture(
            ["/usr/bin/tesseract", "stdin", "stdout", "-l", "eng",
             "--dpi", str(OCR_DPI), "--psm", "6", "tsv"],
            image, remaining_text, remaining(), cpu=8,
        )
        remaining_text -= len(raw)
        page = ET.SubElement(root, f"{NS}page", {
            "width": str(width / scale), "height": str(height / scale), "ocr": "yes",
        })
        lines = raw.decode("utf-8").splitlines()
        if not lines or not lines[0].startswith("level\tpage_num\t"):
            raise ValueError("unexpected OCR response")
        for line in lines[1:]:
            fields = line.split("\t", 11)
            if len(fields) != 12 or fields[0] not in ("1", "2", "3", "4", "5"):
                raise ValueError("malformed OCR row")
            if fields[0] != "5":
                continue
            remaining_words -= 1
            if remaining_words < 0:
                raise ValueError("OCR word limit exceeded")
            x, y, w, h = map(int, fields[6:10])
            confidence = float(fields[10])
            if (x < 0 or y < 0 or w <= 0 or h <= 0 or x + w > width or y + h > height
                    or not math.isfinite(confidence) or not 0 <= confidence <= 100):
                raise ValueError("invalid OCR word geometry")
            ET.SubElement(page, f"{NS}word", {
                "xMin": str(x / scale), "yMin": str(y / scale),
                "xMax": str((x + w) / scale), "yMax": str((y + h) / scale),
                "confidence": str(confidence),
            }).text = fields[11]
    return root


def box(word):
    x0, y0, x1, y1 = (float(word.attrib[key]) for key in ("xMin", "yMin", "xMax", "yMax"))
    if not all(map(math.isfinite, (x0, y0, x1, y1))) or not (x0 < x1 and y0 < y1):
        raise ValueError("invalid word rectangle")
    return x0, y0, x1, y1


def infer_bounds(rows, headers, outer):
    """Find one common horizontal gutter between each pair of known headers."""
    word_groups = [header.split() for header in headers]
    first = rows[0] if rows else []
    if [token[3] for token in first] != [word for group in word_groups for word in group]:
        raise ValueError("cannot locate expected header anchors")

    occupied = []
    for left, right in sorted((token[1], token[2]) for row in rows for token in row):
        if occupied and left <= occupied[-1][1]:
            occupied[-1] = (occupied[-1][0], max(right, occupied[-1][1]))
        else:
            occupied.append((left, right))
    gaps = [(a[1], b[0]) for a, b in zip(occupied, occupied[1:])]
    bounds = [outer[0]]
    offset = 0
    for group in word_groups[:-1]:
        offset += len(group)
        start, end = first[offset - 1][2], first[offset][1]
        candidates = [(max(a, start), min(b, end)) for a, b in gaps
                      if min(b, end) - max(a, start) >= MIN_GUTTER]
        if len(candidates) != 1:
            raise ValueError("no unique whitespace gutter between header anchors")
        a, b = candidates[0]
        bounds.append((a + b) / 2)
    return [*bounds, outer[-1]]


def page_rows(page, bounds, top, bottom, remaining, infer_headers=None):
    width, height = (float(page.attrib[key]) for key in ("width", "height"))
    if not all(map(math.isfinite, (width, height))) or bounds[-1] > width or bottom > height:
        raise ValueError("table region exceeds page dimensions")
    cells = []
    for word in page.iter(f"{NS}word"):
        remaining -= 1
        if remaining < 0:
            raise ValueError("PDF word limit exceeded")
        x0, y0, x1, y1 = box(word)
        if x1 <= bounds[0] or x0 >= bounds[-1] or y1 <= top or y0 >= bottom:
            continue
        if x0 < bounds[0] or x1 > bounds[-1] or y0 < top or y1 > bottom:
            raise ValueError("word intersects a table boundary")
        if page.attrib.get("ocr") == "yes" and float(word.attrib["confidence"]) < OCR_MIN_CONFIDENCE:
            raise ValueError("low-confidence OCR inside the table")
        text = word.text or ""
        if not text.strip() or "\ufffd" in text:
            raise ValueError("unusable table text")
        cells.append((y0, x0, x1, text))
    rows = []
    anchor = -math.inf
    tolerance = OCR_ROW_TOLERANCE if page.attrib.get("ocr") == "yes" else ROW_TOLERANCE
    for token in sorted(cells):
        if token[0] - anchor > tolerance:
            rows.append([])
            anchor = token[0]
        rows[-1].append(token)
    for row in rows:
        row.sort(key=lambda token: token[1])
    if infer_headers is not None:
        bounds = infer_bounds(rows, infer_headers, bounds)
    table = []
    for row in rows:
        columns = [[] for _ in bounds[1:]]
        prior_right = -math.inf
        for _, x0, x1, text in row:
            column = bisect_right(bounds, x0) - 1
            if x1 > bounds[column + 1]:
                raise ValueError("word intersects a table separator")
            if x0 < prior_right - 0.25:
                raise ValueError("overlapping words at a table row")
            prior_right = x1
            columns[column].append(text)
        table.append([" ".join(words) for words in columns])
    return table, remaining


def convert(root, bounds, top, bottom, headers, output_format, join_pages, infer):
    pages = list(root.iter(f"{NS}page"))
    if not 0 < len(pages) <= PAGES:
        raise ValueError("unsupported PDF page count")
    result = []
    remaining = WORDS
    slots = 0
    for number, page in enumerate(pages, start=1):
        rows, remaining = page_rows(page, bounds, top, bottom, remaining, headers if infer else None)
        if not rows or rows[0] != headers or len(rows) < 2:
            raise ValueError("expected table header and body on every page")
        slots += len(headers) * len(rows)
        if slots > 32768:
            raise ValueError("table slot limit exceeded")
        result.append({"page": number, "headers": headers, "rows": [
            [{"text": text} for text in row] for row in rows[1:]
        ], "continues_previous": join_pages and number > 1})
    return {"format": output_format, "pages": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--columns", type=float, nargs="+",
                      help="ordered PDF point boundaries: left, separators, right")
    mode.add_argument("--infer-columns", type=float, nargs=2, metavar=("LEFT", "RIGHT"),
                      help="infer unique aligned whitespace gaps between known column headers")
    parser.add_argument("--top", type=float, required=True)
    parser.add_argument("--bottom", type=float, required=True)
    parser.add_argument("--header", action="append", required=True)
    parser.add_argument("--format", choices=("html", "markdown", "csv"), required=True)
    parser.add_argument("--join-pages", action="store_true",
                        help="assert that the selected regions are one continued table")
    parser.add_argument("--ocr-english", action="store_true",
                        help="render up to eight pages and recognize English text locally")
    args = parser.parse_args()
    infer = args.infer_columns is not None
    bounds = args.infer_columns if infer else args.columns
    min_headers = 2 if infer else 1
    if (not 2 <= len(bounds) <= 65 or not min_headers <= len(args.header) <= 64
            or (not infer and len(args.header) != len(bounds) - 1)
            or any(not header.strip() for header in args.header)
            or not all(map(math.isfinite, [*bounds, args.top, args.bottom]))
            or bounds[0] < 0 or not 0 <= args.top < args.bottom
            or any(a >= b for a, b in zip(bounds, bounds[1:]))):
        parser.error("invalid table region or headers")
    try:
        pdf = sys.stdin.buffer.read(INPUT_BYTES + 1)
        result = convert(
            ocr_xml(pdf) if args.ocr_english else extract_xml(pdf),
            bounds, args.top, args.bottom, args.header,
            args.format, args.join_pages, infer,
        )
        payload = json.dumps(result, ensure_ascii=False, separators=(",", ":")).encode()
        if len(payload) > REQUEST_BYTES:
            raise ValueError("table request exceeds stitcher input limit")
    except (OSError, KeyError, ValueError, ET.ParseError, subprocess.TimeoutExpired):
        print("Could not extract a supported table within the configured bounds.", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
