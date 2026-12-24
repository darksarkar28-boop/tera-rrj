#!/usr/bin/env python3
"""Route an upright cropped text line to pinned Paddle ONNX or local Tesseract."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import unicodedata

from recognize import LANGUAGES, MAX_LANGUAGES, MAX_PIXELS, parse_pgm
from ctc_lexicon import load_lexicon, rescore

V6 = "PP-OCRv6_small_rec_onnx"
ROUTES = {"hin": "devanagari_PP-OCRv5_mobile_rec_onnx",
          "tam": "ta_PP-OCRv5_mobile_rec_onnx", "ara": "arabic_PP-OCRv5_mobile_rec_onnx",
          "urd": "arabic_PP-OCRv5_mobile_rec_onnx", "kor": "korean_PP-OCRv5_mobile_rec_onnx",
          **{lang: V6 for lang in ("chi_sim", "chi_tra", "jpn", "eng")}}
ROOT = Path(__file__).resolve().parent
MIN_TOKEN_MEAN = 0.80  # heuristic routing threshold, not a calibrated CER prediction
MAX_LINE_WIDTH = 1600  # resized width; keeps CTC work and logits bounded


def read_pinned(path, expected, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        st = os.fstat(source.fileno())
        if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= limit:
            raise ValueError("invalid model artifact size")
        data = source.read(limit + 1)
    if len(data) != st.st_size or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError("model artifact digest mismatch")
    return data


def primary(image, model_dir, name, lexicon=None):
    # This runs only inside the resource-limited worker process.
    import numpy as np
    import onnxruntime as ort
    import yaml
    from PIL import Image, ImageChops

    parse_pgm(image)
    manifests = json.loads((ROOT / "onnx-models.json").read_text())
    entry = manifests[name]
    directory = model_dir / name
    model = read_pinned(directory / "inference.onnx", entry["sha256"]["inference.onnx"], 32*1024*1024)
    config = read_pinned(directory / "inference.yml", entry["sha256"]["inference.yml"], 256*1024)
    post = yaml.safe_load(config)["PostProcess"]
    if post["name"] != "CTCLabelDecode":
        raise ValueError("unsupported model decoder")
    dictionary = [""] + post["character_dict"] + [" "]
    if not 2 < len(dictionary) <= 20000 or any(not isinstance(c, str) for c in dictionary):
        raise ValueError("invalid model alphabet")

    _, dims, _, pixels = image.split(b"\n", 3)
    w, h = map(int, dims.split())
    raster = Image.frombytes("L", (w, h), pixels)
    ink = ImageChops.invert(raster).point(lambda v: 255 if v > 48 else 0)
    bbox = ink.getbbox()
    if bbox is None:
        return None
    left, top, right, bottom = bbox
    raster = raster.crop((max(0, left-4), max(0, top-4), min(w, right+4), min(h, bottom+4)))
    resize_w = math.ceil(raster.width * 48 / raster.height)
    if not 1 <= resize_w <= MAX_LINE_WIDTH:
        return None
    # The upstream config specifies 48px height, at least 320px padded width,
    # three channels, normalization to [-1,1]. Grayscale makes BGR/RGB identical.
    values = np.asarray(raster.resize((resize_w, 48), Image.Resampling.BILINEAR), dtype=np.float32)
    values = values / 127.5 - 1.0
    tensor = np.zeros((1, 3, 48, max(320, resize_w)), dtype=np.float32)
    tensor[:, :, :, :resize_w] = values

    ort.set_default_logger_severity(3)
    ort.disable_telemetry_events()
    options = ort.SessionOptions()
    options.intra_op_num_threads = 1
    options.inter_op_num_threads = 1
    options.log_severity_level = 3
    session = ort.InferenceSession(model, sess_options=options, providers=["CPUExecutionProvider"])
    inputs, outputs = session.get_inputs(), session.get_outputs()
    if (len(inputs) != 1 or inputs[0].name != "x" or inputs[0].type != "tensor(float)"
            or len(outputs) != 1 or outputs[0].type != "tensor(float)"):
        raise ValueError("model input/output contract differs")
    prediction = session.run(None, {"x": tensor})[0]
    if (prediction.ndim != 3 or prediction.shape[0] != 1 or prediction.shape[2] != len(dictionary)
            or not 0 < prediction.shape[1] <= 800 or not np.isfinite(prediction).all()
            or prediction.min() < 0 or prediction.max() > 1.0001
            or not np.allclose(prediction.sum(axis=2), 1, atol=0.001)):
        raise ValueError("unexpected CTC probability tensor")
    probs = prediction[0]
    tokens = probs.argmax(axis=1)
    selection = [i for i, token in enumerate(tokens)
                 if token and (i == 0 or token != tokens[i-1])]
    if not selection:
        return None
    score = float(probs[selection, tokens[selection]].mean())
    chosen = tuple(int(tokens[i]) for i in selection)
    lexicon_status = "not_requested"
    if lexicon is not None:
        if name == ROUTES["ara"]:
            # The model uses visual RTL order: logical lexicon paths do not
            # reliably correspond to its token sequence.
            lexicon_status = "unsupported_visual_rtl"
        else:
            chosen, lexicon_status = rescore(probs, dictionary, chosen, lexicon)
    text = "".join(dictionary[token] for token in chosen)
    if name == ROUTES["ara"]:
        # The official Arabic model emits visual order. Restore RTL ordering
        # using the same bidi implementation as the upstream predictor.
        from bidi.algorithm import get_display
        text = get_display(text)
    text = unicodedata.normalize("NFC", text.strip())
    if not text or "\ufffd" in text or score < MIN_TOKEN_MEAN:
        return None
    return {"engine": name.removesuffix("_onnx") + "_onnx_cpu", "model_revision": entry["revision"],
            "text": text, "mean_token_probability": score, "lexicon_status": lexicon_status}


def read_image():
    return parse_pgm(sys.stdin.buffer.read(MAX_PIXELS + 64))


def route(image, languages, model_dir, tessdata, lexicon=None):
    if (not 1 <= len(languages) <= MAX_LANGUAGES or len(set(languages)) != len(languages)
            or not set(languages) <= LANGUAGES):
        raise ValueError("unsupported language set")
    # Only jointly supported model routes are eligible. Never pick one model
    # arbitrarily for mixed scripts from different recognition families.
    choices = {ROUTES.get(lang) for lang in languages}
    # Explicitly validated Hindi + Latin line path: the Devanagari model
    # alphabet includes English letters and digits. Other cross-family mixes
    # remain on the fallback.
    if set(languages) == {"hin", "eng"}:
        choices = {ROUTES["hin"]}
    reason = "unsupported_primary_language_mix"
    if len(choices) == 1 and None not in choices:
        name = next(iter(choices))
        directory = model_dir / name
        files = [directory / "inference.onnx", directory / "inference.yml"]
        # A partially installed or corrupted model is an integrity failure,
        # not a reason to silently label an alternate decoder successful.
        present = [os.path.lexists(p) for p in files]
        if any(present) and not all(present):
            raise ValueError("incomplete primary model")
        if all(present):
            env = {"LANG":"C.UTF-8", "PATH":"/usr/bin:/bin", "OMP_NUM_THREADS":"1",
                   "OPENBLAS_NUM_THREADS":"1", "PYTHONPATH":os.environ.get("PYTHONPATH", "")}
            command = ["/usr/bin/prlimit", "--cpu=20:20", "--as=2147483648:2147483648",
                     "--core=0:0", "--", sys.executable, str(Path(__file__).resolve()),
                     "--worker", name, "--onnx-models", str(model_dir)]
            if lexicon is not None:
                command.extend(["--lexicon", str(lexicon)])
            try:
                result = subprocess.run(
                    command, input=image, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    timeout=25, check=False, env=env,
                )
            except subprocess.TimeoutExpired:
                result = None
            if result is not None and result.returncode == 2:
                raise ValueError("primary model integrity or contract validation failed")
            if result is not None and result.returncode == 0:
                parsed = json.loads(result.stdout)
                parsed["languages"] = languages
                parsed["fallback_reason"] = None
                return parsed
            reason = "primary_unavailable_or_uncertain"
        else:
            reason = "primary_not_installed"
    command = ["/usr/bin/python3", str(ROOT / "recognize.py"), "--models", str(tessdata)]
    for lang in languages:
        command.extend(["--language", lang])
    result = subprocess.run(command, input=image, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=30, check=False, env={"LANG":"C.UTF-8","PATH":"/usr/bin:/bin"})
    if result.returncode:
        raise ValueError("local fallback failed")
    parsed = json.loads(result.stdout)
    parsed["fallback_reason"] = reason
    parsed["lexicon_status"] = "not_applied_fallback" if lexicon is not None else "not_requested"
    return parsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--onnx-models", type=Path, required=True)
    parser.add_argument("--models", type=Path, help="pinned Tesseract fallback model directory")
    parser.add_argument("--language", choices=sorted(LANGUAGES), action="append")
    parser.add_argument("--lexicon", type=Path, help="operator-provisioned NFC JSON line lexicon")
    parser.add_argument("--worker", choices=sorted(set(ROUTES.values())), help=argparse.SUPPRESS)
    args = parser.parse_args()
    start = time.monotonic()
    try:
        image = read_image()
        words = load_lexicon(args.lexicon) if args.lexicon is not None else None
        if args.worker:
            result = primary(image, args.onnx_models, args.worker, words)
            if result is None:
                return 3
        else:
            if args.models is None or not args.language:
                parser.error("models and language are required")
            result = route(image, args.language, args.onnx_models, args.models, args.lexicon)
        result["elapsed_ms"] = round((time.monotonic()-start)*1000)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
        print("Local line OCR validation failed.", file=sys.stderr)
        return 2
    except Exception:
        # Native runtime/library failure: the parent may try the verified
        # fallback; no source text or exception details are emitted.
        print("Local primary inference failed.", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
