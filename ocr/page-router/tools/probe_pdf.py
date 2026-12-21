#!/usr/bin/env python3
"""Read-only Linux pilot for conservative, local PDF page routing."""

import argparse
from collections import Counter
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import unicodedata

INPUT_CAP = 16 * 1024 * 1024
OUTPUT_CAP = 1024 * 1024
PAGE_CAP = 64
WORKER_TIMEOUT = 3
TOOLS = Path("/usr/bin")


class ProbeError(Exception):
    """A bounded failure that does not expose parser diagnostics or source text."""


def read_pdf(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= INPUT_CAP:
                raise ProbeError("expected a regular PDF file within the input limit")
            data = f.read(INPUT_CAP + 1)
    except OSError:
        raise ProbeError("could not open the PDF") from None
    if len(data) > INPUT_CAP or not data.startswith(b"%PDF-"):
        raise ProbeError("unsupported or oversized PDF input")
    return data


def run_worker(tool, args, data):
    # Regular files allow the child's kernel-enforced size limit to bound both
    # stdout and diagnostics. Never emit the PDF's contents or metadata.
    command = [
        str(TOOLS / "prlimit"), "--as=536870912", "--cpu=2:3",
        f"--fsize={OUTPUT_CAP + 1}", "--core=0", "--",
        str(TOOLS / tool), *args,
    ]
    with (tempfile.TemporaryDirectory() as work, tempfile.TemporaryFile() as stdout,
          tempfile.TemporaryFile() as stderr):
        try:
            result = subprocess.run(
                command, input=data, stdout=stdout, stderr=stderr,
                timeout=WORKER_TIMEOUT, env={"LC_ALL": "C", "HOME": work}, cwd=work, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise ProbeError("local PDF worker unavailable or timed out") from None
        if result.returncode != 0:
            raise ProbeError("local PDF worker rejected the document or exceeded a limit")
        stdout.seek(0)
        output = stdout.read(OUTPUT_CAP + 1)
    if len(output) > OUTPUT_CAP:
        raise ProbeError("local PDF worker exceeded the output limit")
    return output


def classify(page, text):
    visible = [ch for ch in text if not ch.isspace()]
    suspicious = sum(
        ch == "\ufffd" or unicodedata.category(ch) in {"Cc", "Co", "Cs", "Cn"}
        for ch in visible
    )
    if suspicious:
        route, reason = "ocr_required", "unreliable_text_mapping"
    elif not visible:
        route, reason = "ocr_required", "no_text_layer"
    elif len(visible) < 16 or sum(ch.isalpha() for ch in visible) < 8:
        route, reason = "ocr_required", "sparse_text_layer"
    else:
        route, reason = "digital_text_candidate", "readable_text_layer"
    encoded = text.encode("utf-8")
    entropy = -sum((count / len(encoded)) * math.log2(count / len(encoded))
                   for count in Counter(encoded).values()) if encoded else 0
    return {
        "page": page, "route": route, "reason": reason, "visible_glyphs": len(visible),
        "suspicious_glyphs": suspicious, "text_byte_entropy": round(entropy, 4),
    }


def probe(data):
    info = run_worker("pdfinfo", ["-"], data)
    pages = re.search(rb"^Pages:[ \t]+([0-9]+)[ \t]*$", info, re.MULTILINE)
    encrypted = re.search(rb"^Encrypted:[ \t]+yes\b", info, re.MULTILINE)
    if not pages or encrypted:
        raise ProbeError("unreadable or encrypted PDF")
    page_count = int(pages[1])
    if not 1 <= page_count <= PAGE_CAP:
        raise ProbeError("PDF page count exceeds the supported probe range")
    extracted = run_worker("pdftotext", ["-enc", "UTF-8", "-f", "1", "-l", str(page_count), "-", "-"], data)
    try:
        split = extracted.decode("utf-8", errors="strict").split("\f")
    except UnicodeError:
        raise ProbeError("local PDF worker returned invalid text") from None
    if len(split) != page_count + 1 or split[-1]:
        raise ProbeError("local PDF worker did not return one result per page")
    return [classify(index, text) for index, text in enumerate(split[:-1], 1)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pdf", type=Path)
    args = parser.parse_args()
    try:
        report = probe(read_pdf(args.pdf))
    except ProbeError as error:
        parser.exit(2, f"probe failed: {error}\n")
    print(json.dumps({"pages": report}, allow_nan=False))


if __name__ == "__main__":
    main()
