#!/usr/bin/env python3
"""Installation-only download of pinned official PaddlePaddle models."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


def provision(destination):
    manifest = json.loads((ROOT / "onnx-models.json").read_text())
    destination.mkdir(parents=True, exist_ok=True)
    for model, entry in manifest.items():
        revision = entry["revision"]
        if not re.fullmatch(r"[A-Za-z0-9_-]+_onnx", model) or not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("invalid official model pin")
        if set(entry["sha256"]) != {"inference.onnx", "inference.yml"}:
            raise ValueError("invalid artifact set")
        directory = destination / model
        directory.mkdir(exist_ok=True)
        for name, digest in entry["sha256"].items():
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("invalid artifact digest")
            limit = 32*1024*1024 if name.endswith(".onnx") else 256*1024
            path = directory / name
            with tempfile.TemporaryDirectory(dir=directory, prefix="download-") as work:
                pending = Path(work) / name
                subprocess.run(
                    ["/usr/bin/curl", "--fail", "--location", "--retry", "3", "--max-time", "90",
                     "--max-filesize", str(limit),
                     f"https://huggingface.co/PaddlePaddle/{model}/resolve/{revision}/{name}",
                     "-o", str(pending)], check=True, timeout=180,
                )
                if pending.stat().st_size > limit or hashlib.sha256(pending.read_bytes()).hexdigest() != digest:
                    raise ValueError("official model artifact digest mismatch")
                pending.replace(path)
            print(f"{model}/{name}: SHA-256 verified", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    provision(parser.parse_args().destination)
