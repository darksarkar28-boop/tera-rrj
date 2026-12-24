#!/usr/bin/env python3
"""Bounded, local OCR packet segmentation. No raw OCR text is returned."""
from __future__ import annotations

import argparse
import csv
import io
import math
import hashlib
import json
import os
import re
import resource
import subprocess
import sys
import time
from dataclasses import dataclass

MAX_PAGES = 300
MAX_PDF = 64 * 1024 * 1024
MAX_RASTER = 2048 * 2048 + 1024
MAX_TEXT = 256 * 1024
HEADINGS = {
    "mortgage_note": {"mortgage note", "promissory note"},
    "w2_tax": {"form w-2", "form w2", "wage and tax statement"},
    "bank_statement": {"bank statement", "account statement"},
    "medical_claim": {"medical claim", "health insurance claim"},
    "lab_report": {"lab report", "laboratory report"},
    "id_card": {"identity card", "identification card"},
    "exhibit": {"exhibit"},
    "closing_disclosure": {"closing disclosure"},
    "insurance_eob": {"explanation of benefits"},
    "paystub": {"paystub", "pay stub", "earnings statement"},
    "title_deed": {"title deed", "property deed"},
    "power_of_attorney": {"power of attorney"},
}
NUMBER = re.compile(r"page\s+([1-9][0-9]{0,2})(?:\s+of\s+([1-9][0-9]{0,2}))?$")


class PacketError(Exception):
    """Only constant error messages; never echo document contents."""


@dataclass(frozen=True)
class Page:
    tag: str
    number: int | None
    total: int | None
    reason: str | None


def page_evidence(text: str) -> Page:
    lines = [" ".join(line.lower().split()) for line in text.splitlines() if line.strip()]
    headers = lines[:8]
    tags = {
        tag
        for tag, names in HEADINGS.items()
        if any(line in names or (tag == "exhibit" and re.fullmatch(r"exhibit [a-z0-9]{1,4}", line))
               for line in headers[:3])
    }
    # Consider only a header/footer page marker; body references are not evidence.
    markers = {m.groups() for line in headers + lines[-3:] if (m := NUMBER.fullmatch(line))}
    if len(tags) != 1:
        return Page("unknown", None, None, "blank_page" if not lines else "unknown_or_ambiguous_header")
    tag = next(iter(tags))
    if len(markers) != 1:
        return Page(tag, None, None, "missing_or_conflicting_page_number")
    n, total = markers.pop()
    n, total = int(n), int(total) if total else None
    if n > MAX_PAGES or (total is not None and (total > MAX_PAGES or n > total)):
        return Page(tag, None, None, "invalid_page_number")
    return Page(tag, n, total, None if total is not None else "missing_document_total")


def ocr_evidence(raw: bytes, width: int, height: int) -> Page:
    """Read actual Tesseract TSV word confidence and geometry, not caller estimates."""
    try:
        rows = csv.DictReader(io.StringIO(raw.decode("utf-8", errors="strict")), delimiter="\t")
        required = {"level", "block_num", "par_num", "line_num", "left", "top", "width",
                    "height", "conf", "text"}
        if not required.issubset(rows.fieldnames or []):
            raise ValueError
        lines: dict[tuple[int, int, int], list[tuple[int, int, str, float]]] = {}
        for row in rows:
            if row["level"] != "5" or not row["text"].strip():
                continue
            x, y, w, h = (int(row[key]) for key in ("left", "top", "width", "height"))
            conf = float(row["conf"])
            if not (0 <= x < x+w <= width and 0 <= y < y+h <= height
                    and math.isfinite(conf) and 0 <= conf <= 100):
                raise ValueError
            key = tuple(int(row[k]) for k in ("block_num", "par_num", "line_num"))
            lines.setdefault(key, []).append((x, y, row["text"], conf))
    except (ValueError, TypeError, KeyError, UnicodeError, AttributeError):
        raise PacketError("invalid OCR geometry or confidence") from None
    ordered = sorted(lines.values(), key=lambda line: (min(w[1] for w in line), min(w[0] for w in line)))
    text_lines = [" ".join(w[2] for w in sorted(line)) for line in ordered]
    page = page_evidence("\n".join(text_lines))
    # Low-confidence header/page-marker tokens cannot produce a trusted boundary.
    for index, line in enumerate(ordered):
        if index < 3 or NUMBER.fullmatch(" ".join(text_lines[index].lower().split())):
            if any(w[3] < 70 for w in line):
                return Page(page.tag, None, None, "low_confidence_boundary_evidence")
    return page


def segment(pages: list[Page]) -> dict:
    if not 1 <= len(pages) <= MAX_PAGES:
        raise PacketError("page count outside limit")
    ranges: list[dict] = []
    review: dict[int, set[str]] = {}

    def mark(i: int, why: str) -> None:
        review.setdefault(i, set()).add(why)

    for i, page in enumerate(pages, 1):
        previous = pages[i - 2] if i > 1 else None
        consecutive = (
            previous is not None and page.tag != "unknown" and page.tag == previous.tag
            and page.tag != "exhibit" and page.number is not None and previous.number is not None
            and page.number == previous.number + 1 and page.total == previous.total
            and (previous.total is None or previous.number < previous.total)
        )
        if page.reason:
            mark(i, page.reason)
        if consecutive:
            ranges[-1]["end_page"] = i
        else:
            ranges.append({"start_page": i, "end_page": i, "doc_type_tag": page.tag})
            if page.number != 1 and page.tag != "unknown":
                mark(i, "unconfirmed_document_start")
            if previous and previous.total is not None and previous.number != previous.total:
                mark(i - 1, "incomplete_document")
            # Same type with an explicit restart is a new document; a missing
            # page marker must never silently join two same-type documents.
        if page.tag == "exhibit":
            # A one-page exhibit must remain its own range; identify whether
            # either of its immediate two-page neighborhood is uncertain.
            if page.number != 1 or page.total not in (None, 1):
                mark(i, "exhibit_requires_review")

    last = pages[-1]
    if last.total is not None and last.number != last.total:
        mark(len(pages), "incomplete_document")
    for row in ranges:
        row["review_required"] = any(row["start_page"] <= i <= row["end_page"] for i in review)
    return {
        "engine": "poppler_tesseract_header_sequence_v1",
        "page_count": len(pages),
        "split_indices": ranges,
        "review": [{"page_index": i, "reasons": sorted(review[i])} for i in sorted(review)],
        "sequence_consistent": not review,
        "automatic_split_authorized": False,
        "review_delivery": "not_dispatched",
    }


def anonymous(name: str):
    return os.fdopen(os.memfd_create(name, os.MFD_CLOEXEC), "w+b")


def run_tool(argv: list[str], source, cap: int, deadline: float) -> bytes:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise PacketError("packet processing deadline exceeded")
    timeout = min(remaining, 20)

    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024**2,) * 2)
        resource.setrlimit(resource.RLIMIT_FSIZE, (cap, cap))
        resource.setrlimit(resource.RLIMIT_CPU, (18, 19))

    with anonymous("packet-output") as output:
        source.seek(0)
        try:
            result = subprocess.run(
                argv, stdin=source, stdout=output, stderr=subprocess.DEVNULL,
                cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
                              "OMP_THREAD_LIMIT": "1", "HOME": "/nonexistent"},
                timeout=timeout, check=False, preexec_fn=limits,
            )
        except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError):
            raise PacketError("local document engine unavailable or timed out") from None
        if result.returncode != 0:
            raise PacketError("local document engine rejected input or exceeded limits")
        output.seek(0)
        data = output.read(cap + 1)
        if len(data) >= cap:
            raise PacketError("local document engine output exceeded limit")
        return data


def classify_pdf(source, limit: int = MAX_PAGES, seconds: int = 600) -> dict:
    if not 1 <= limit <= MAX_PAGES or not 1 <= seconds <= 600:
        raise PacketError("invalid processing limits")
    start = time.monotonic()
    deadline = start + seconds
    with anonymous("packet-input") as pdf:
        data = source.read(MAX_PDF + 1)
        if len(data) > MAX_PDF or not data.startswith(b"%PDF-"):
            raise PacketError("invalid or oversized PDF")
        digest = hashlib.sha256(data).hexdigest()
        pdf.write(data)
        del data
        info = run_tool(["/usr/bin/pdfinfo", "-"], pdf, MAX_TEXT, deadline)
        match = re.search(rb"^Pages:\s+([1-9][0-9]*)\s*$", info, re.M)
        if not match or not re.search(rb"^Encrypted:\s+no\s*$", info, re.M):
            raise PacketError("PDF page count unavailable or encrypted")
        count = int(match[1])
        if count > limit:
            raise PacketError("PDF exceeds page limit")
        pages = []
        for n in range(1, count + 1):
            raster = run_tool(
                ["/usr/bin/pdftoppm", "-f", str(n), "-l", str(n), "-singlefile",
                 "-scale-to", "2048", "-gray", "-"], pdf, MAX_RASTER, deadline)
            # Poppler's single P5 output is constrained to 2048px on each dimension.
            match = re.match(rb"P5\s+(\d+)\s+(\d+)\s+255\n", raster)
            if not match:
                raise PacketError("invalid raster output")
            w, h = map(int, match.groups())
            if not (1 <= w <= 2048 and 1 <= h <= 2048 and len(raster) - match.end() == w*h):
                raise PacketError("invalid raster dimensions")
            with anonymous("packet-page") as image:
                image.write(raster)
                raw = run_tool(
                    ["/usr/bin/tesseract", "stdin", "stdout", "-l", "eng", "--psm", "3", "tsv"],
                    image, MAX_TEXT, deadline)
            pages.append(ocr_evidence(raw, w, h))
    result = segment(pages)
    result["source_sha256"] = digest
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max-pages", type=int, default=MAX_PAGES)
    parser.add_argument("--deadline-seconds", type=int, default=600)
    args = parser.parse_args()
    try:
        report = classify_pdf(sys.stdin.buffer, args.max_pages, args.deadline_seconds)
    except PacketError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(report, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
