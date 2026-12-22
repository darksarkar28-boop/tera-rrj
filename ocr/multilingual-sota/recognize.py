#!/usr/bin/env python3
"""Bounded Linux local CPU OCR fallback for pre-cropped grayscale text blocks."""
import argparse
from contextlib import ExitStack
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata

MODEL_COMMIT = "65727574dfcd264acbb0c3e07860e4e9e9b22185"
LANGUAGES = frozenset(("hin", "tam", "pan", "ara", "urd", "chi_sim", "chi_tra", "jpn", "kor", "eng"))
MAX_PIXELS = 12_000_000
MAX_MODEL_BYTES = 16 * 1024 * 1024
MAX_TEXT = 1024 * 1024
MAX_LANGUAGES = 3


def parse_pgm(data):
    # Narrow canonical raw PGM subset, no decompression, comments, or multiple frames.
    match = re.match(rb"P5\n([1-9][0-9]{0,4}) ([1-9][0-9]{0,4})\n255\n", data)
    if not match:
        raise ValueError("expected canonical P5 grayscale raster")
    width, height = map(int, match.groups())
    if (not 8 <= width <= 12000 or not 8 <= height <= 12000
            or width * height > MAX_PIXELS or len(data) - match.end() != width * height):
        raise ValueError("invalid raster dimensions")
    return data


def model_pins():
    lines = Path(__file__).with_name("tessdata-fast.sha256").read_text(encoding="ascii").splitlines()
    pins = {}
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  ([a-z_]+)\.traineddata", line)
        if not match or match[2] in pins:
            raise ValueError("invalid model pin manifest")
        pins[match[2]] = match[1]
    if set(pins) != LANGUAGES:
        raise ValueError("incomplete model pin manifest")
    return pins


def sealed_model(path, expected, resources):
    # Verify the exact bytes the child will read, even if the original source
    # is replaced after verification. Only traineddata (never the document)
    # is exposed via a named symlink in the private model directory.
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "rb") as source:
        st = os.fstat(source.fileno())
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= MAX_MODEL_BYTES:
            raise ValueError("unsupported model file")
        data = source.read(MAX_MODEL_BYTES + 1)
    if len(data) != st.st_size or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("model digest mismatch")
    if not hasattr(fcntl, "F_ADD_SEALS"):
        raise ValueError("Linux model sealing is unavailable")
    fd = os.memfd_create("rrj-tessdata", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    model = resources.enter_context(os.fdopen(fd, "w+b"))
    model.write(data)
    model.flush()
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK
                | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
    return fd


def recognize(image, langs, models):
    parse_pgm(image)
    if (not 1 <= len(langs) <= MAX_LANGUAGES or len(langs) != len(set(langs))
            or not set(langs) <= LANGUAGES):
        raise ValueError("unsupported or repeated languages")
    start = time.monotonic()
    pins = model_pins()
    with ExitStack() as resources:
        directory = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="rrj-language-")))
        fds = []
        for lang in langs:
            name = lang + ".traineddata"
            fd = sealed_model(models / name, pins[lang], resources)
            fds.append(fd)
            (directory / name).symlink_to(f"/proc/self/fd/{fd}")
        # stdout is bounded by RLIMIT_FSIZE; no named image or result is written.
        out = resources.enter_context(os.fdopen(os.memfd_create("rrj-ocr-result", os.MFD_CLOEXEC), "w+b"))
        result = subprocess.run(
            ["/usr/bin/prlimit", "--cpu=20:20", "--as=1073741824:1073741824",
             f"--fsize={MAX_TEXT}:{MAX_TEXT}", "--core=0:0", "--",
             "/usr/bin/tesseract", "stdin", "stdout", "--tessdata-dir", str(directory),
             "-l", "+".join(langs), "--oem", "1", "--psm", "6", "--dpi", "300"],
            input=image, stdout=out, stderr=subprocess.DEVNULL, pass_fds=tuple(fds),
            timeout=25, check=False, env={"LANG": "C.UTF-8", "PATH": "/usr/bin:/bin",
                                         "OMP_THREAD_LIMIT": "1", "TMPDIR": str(directory)},
        )
        if result.returncode or out.tell() >= MAX_TEXT:
            raise ValueError("local OCR failed or exceeded configured limits")
        out.seek(0)
        text = out.read(MAX_TEXT + 1).decode("utf-8").strip()
        if not text or "\ufffd" in text:
            raise ValueError("no usable recognized text")
    return {"engine": "tesseract_lstm_cpu_fallback", "model_commit": MODEL_COMMIT,
            "languages": langs, "text": unicodedata.normalize("NFC", text),
            "elapsed_ms": round((time.monotonic() - start) * 1000)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models", type=Path, required=True, help="operator-provisioned pinned traineddata directory")
    parser.add_argument("--language", choices=sorted(LANGUAGES), action="append", required=True)
    args = parser.parse_args()
    try:
        result = recognize(sys.stdin.buffer.read(MAX_PIXELS + 64), args.language, args.models)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        print("Local OCR could not recognize a supported image with verified models.", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
