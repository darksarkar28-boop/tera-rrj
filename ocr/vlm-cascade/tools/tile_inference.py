#!/usr/bin/env python3
"""Run an operator-approved ONNX tile scorer on a local grayscale raster."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

import numpy as np
import onnxruntime as ort

TILE = 64
TILE_BYTES = TILE * TILE * np.dtype(np.float32).itemsize
MAX_DIM = 2048
MAX_MODEL_BYTES = 8 * 1024 * 1024
MAX_BATCH_TILES = 8


class InferenceError(Exception):
    """Failure without model internals, filenames or page data."""


def read_file(path, limit):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            info = os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
                raise InferenceError("expected a regular input file within its size limit")
            raw = f.read(limit + 1)
    except OSError:
        raise InferenceError("could not open a local input file") from None
    if not 0 < len(raw) <= limit:
        raise InferenceError("input exceeds its size limit")
    return raw


def load_session(model, expected_sha):
    if not re.fullmatch(r"[a-f0-9]{64}", expected_sha) or hashlib.sha256(model).hexdigest() != expected_sha:
        raise InferenceError("model does not match the operator-approved SHA-256")
    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    options.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
    options.log_severity_level = 4
    # Model bytes (not an untrusted path, URL or external weight directory).
    session = ort.InferenceSession(model, sess_options=options, providers=["CPUExecutionProvider"])
    inputs = session.get_inputs()
    outputs = session.get_outputs()
    if len(inputs) != 1 or len(outputs) != 1:
        raise InferenceError("model must have exactly one input and one output")
    source, result = inputs[0], outputs[0]
    if (source.name != "tile" or source.type != "tensor(float)" or len(source.shape) != 4
            or isinstance(source.shape[0], int) or source.shape[1:] != [1, TILE, TILE]
            or result.name != "score" or result.type != "tensor(float)"
            or len(result.shape) != 1 or isinstance(result.shape[0], int)):
        raise InferenceError("model does not implement the tile scorer tensor contract")
    return session


def score_page(page, width, height, batch_bytes, session):
    capacity = min(MAX_BATCH_TILES, batch_bytes // TILE_BYTES)
    if not 1 <= capacity:
        raise InferenceError("configured batch cannot hold a tile")
    raster = np.frombuffer(page, dtype=np.uint8).reshape(height, width)
    boxes = [(x, y, min(x + TILE, width), min(y + TILE, height))
             for y in range(0, height, TILE) for x in range(0, width, TILE)]
    results = []
    batches = 0
    for start in range(0, len(boxes), capacity):
        group = boxes[start:start + capacity]
        # White padding is zero after normalization: float32 ink intensity.
        tensor = np.zeros((len(group), 1, TILE, TILE), dtype=np.float32)
        for idx, (x0, y0, x1, y1) in enumerate(group):
            target = tensor[idx, 0, :y1 - y0, :x1 - x0]
            np.subtract(255.0, raster[y0:y1, x0:x1], out=target, dtype=np.float32)
            target /= np.float32(255)
        scores, = session.run(["score"], {"tile": tensor})
        if (scores.shape != (len(group),) or scores.dtype != np.float32
                or not np.all(np.isfinite(scores)) or np.any((scores < 0) | (scores > 1))):
            raise InferenceError("model returned invalid tile scores")
        results.extend({"bounds_px": box, "score": float(score)}
                       for box, score in zip(group, scores, strict=True))
        batches += 1
    return {"engine": "onnx-cpu", "batches": batches, "tiles": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--model-sha256", required=True)
    parser.add_argument("--width", type=int, required=True)
    parser.add_argument("--height", type=int, required=True)
    parser.add_argument("--batch-bytes", type=int, default=MAX_BATCH_TILES * TILE_BYTES)
    parser.add_argument("page", type=Path)
    args = parser.parse_args()
    try:
        if not (1 <= args.width <= MAX_DIM and 1 <= args.height <= MAX_DIM):
            raise InferenceError("page dimensions are outside the supported range")
        if args.batch_bytes < TILE_BYTES:
            raise InferenceError("configured batch cannot hold a tile")
        expected = args.width * args.height
        page = read_file(args.page, expected)
        if len(page) != expected:
            raise InferenceError("raster byte length does not match dimensions")
        report = score_page(
            page, args.width, args.height, args.batch_bytes,
            load_session(read_file(args.model, MAX_MODEL_BYTES), args.model_sha256),
        )
    except InferenceError as error:
        parser.exit(2, f"inference failed: {error}\n")
    except Exception:
        parser.exit(2, "inference failed: local ONNX runtime rejected the model or input\n")
    print(json.dumps(report, allow_nan=False))


if __name__ == "__main__":
    main()
