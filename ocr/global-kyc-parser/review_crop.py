#!/usr/bin/env python3
"""Offline review of an operator-supplied cropped P5 grayscale MRZ or opaque QR."""
import argparse
import json
import os
import re
import resource
import subprocess
import sys

CAP = 2048*2048 + 128


def engine(argv, data, limit=32*1024):
    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_AS, (768*1024**2,)*2)
        resource.setrlimit(resource.RLIMIT_CPU, (12, 13))
        resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    with os.fdopen(os.memfd_create("review-input", os.MFD_CLOEXEC), "w+b") as source, \
         os.fdopen(os.memfd_create("review-output", os.MFD_CLOEXEC), "w+b") as output:
        source.write(data)
        source.seek(0)
        try:
            proc = subprocess.run(argv, stdin=source, stdout=output, stderr=subprocess.DEVNULL,
                                  cwd="/", env={"PATH":"/usr/bin:/bin", "LANG":"C",
                                                "LC_ALL":"C","HOME":"/nonexistent","OMP_THREAD_LIMIT":"1"},
                                  preexec_fn=limits, timeout=15, check=False)
        except (OSError, subprocess.SubprocessError):
            raise ValueError("local review engine unavailable") from None
        if proc.returncode:
            raise ValueError("local review engine rejected input")
        output.seek(0)
        raw = output.read(limit+1)
        if len(raw) >= limit:
            raise ValueError("local review output exceeded bound")
        return raw


def review(mode, data, worker):
    if len(data) > CAP:
        raise ValueError("identity crop exceeds limit")
    q = json.loads(engine([worker, "quality"], data))
    if mode == "qr":
        return json.loads(engine([worker, "qr"], data))
    report = {"quality":q, "td3_grammar_and_checksums_match":False, "expiry_review":"uncertain",
              "authenticity_verified":False,"kyc_approved":False,"review_required":True}
    if q["quality_review"] != "detail_present":
        return report
    raw = engine(["/usr/bin/tesseract","stdin","stdout","-l","eng","--psm","6",
                  "-c","tessedit_char_whitelist=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<",
                  "-c","load_system_dawg=0","-c","load_freq_dawg=0"],data)
    # No guessed characters, checksum repair, case normalization or OCR payload output.
    lines = [line for line in raw.splitlines() if line]
    if len(lines) != 2 or any(not re.fullmatch(rb"[A-Z0-9<]{44}", line) for line in lines):
        return report
    report.update(json.loads(engine([worker,"mrz-text"], b"\n".join(lines))))
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", required=True, help="Trusted compiled kyc-pixel-review executable")
    parser.add_argument("--mode", required=True,choices=["mrz","qr"])
    args=parser.parse_args()
    try:
        out=review(args.mode,sys.stdin.buffer.read(CAP+1),os.path.abspath(args.worker))
    except (ValueError,KeyError,TypeError):
        print("local identity crop rejected",file=sys.stderr)
        return 2
    print(json.dumps(out,allow_nan=False))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
