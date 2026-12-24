"""Offline single-page document quality probe using PDFium and ONNX Runtime."""
import argparse
import base64
from contextlib import closing
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import socket
import stat
import sys
import time

import numpy as np
import onnxruntime as ort
import pypdfium2 as pdfium

MAX_PDF = 16 * 1024 * 1024
MAX_PAGES = 500
MODEL_DIR = Path(__file__).resolve().parent
# The model is an auditable ReduceMean graph over a 64x64 ink-density raster,
# not a trained OCR/VLM model. Its bytes and digest are immutable in this release.
MODEL_SHA256 = "b471a9c2a04d605d0ad90ab6ad731a68dc49d58b39ad599291319ee7b72c7cde"


def verified_model():
    encoded = (MODEL_DIR / "page-density.onnx.b64").read_bytes()
    if len(encoded) > 2048:
        raise ValueError("model exceeds limit")
    model = base64.b64decode(encoded.strip(), validate=True)
    if hashlib.sha256(model).hexdigest() != MODEL_SHA256:
        raise ValueError("model integrity mismatch")
    return model


def read_pdf(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_PDF:
            raise ValueError("invalid PDF source")
        data = stream.read(MAX_PDF + 1)
    if not data.startswith(b"%PDF-") or len(data) > MAX_PDF:
        raise ValueError("invalid PDF source")
    return data


def rasterize(data, page_number):
    if type(page_number) is not int or page_number < 1:
        raise ValueError("invalid page number")
    # No named raster or output files; the caller's source stays on its mount.
    with pdfium.PdfDocument(data) as doc:
        count = len(doc)
        if not 1 <= count <= MAX_PAGES or page_number > count:
            raise ValueError("page count or range outside limits")
        with closing(doc[page_number-1]) as page:
            w, h = page.get_size()
            if not all(math.isfinite(v) and 0 < v <= 20000 for v in (w, h)):
                raise ValueError("invalid page geometry")
            scale = 64.0 / max(w, h)
            with closing(page.render(scale=scale, grayscale=True)) as bitmap:
                gray = bitmap.to_numpy().copy()
            if gray.ndim == 3 and gray.shape[2] == 1:
                gray = gray[:, :, 0]
            if gray.ndim != 2 or not (1 <= gray.shape[0] <= 64 and 1 <= gray.shape[1] <= 64):
                raise ValueError("unexpected rendered raster")
            # Normalize the actual page area, not synthetic letterbox pixels.
            # Nearest-neighbor stretch is explicit and deterministic.
            iy = np.arange(64) * gray.shape[0] // 64
            ix = np.arange(64) * gray.shape[1] // 64
            ink = (255.0 - gray[iy[:, None], ix[None, :]].astype(np.float32)) / np.float32(255)
            return ink.reshape(1,1,64,64), count


PROVIDERS = {"tensorrt": "TensorrtExecutionProvider",
             "onnx": "CUDAExecutionProvider",
             "cpu_fallback": "CPUExecutionProvider"}
ORDERS = {"tensorrt": ("tensorrt","onnx","cpu_fallback"),
          "onnx": ("onnx","cpu_fallback"),
          "cpu_fallback": ("cpu_fallback",)}


def infer(model, pixels, preferred):
    if preferred not in ORDERS:
        raise ValueError("unknown backend preference")
    attempts = []
    for backend in ORDERS[preferred]:
        provider = PROVIDERS[backend]
        if provider not in ort.get_available_providers():
            attempts.append({"backend":backend,"outcome":"provider_unavailable"})
            continue
        try:
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 1
            opts.inter_op_num_threads = 1
            opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
            opts.log_severity_level = 4
            # A GPU attempt must not silently execute on CPU.
            if backend != "cpu_fallback":
                opts.add_session_config_entry("session.disable_cpu_ep_fallback", "1")
            started = time.monotonic()
            session = ort.InferenceSession(model, sess_options=opts, providers=[provider])
            session.disable_fallback()
            if not session.get_providers() or session.get_providers()[0] != provider:
                raise RuntimeError("requested provider not active")
            result = session.run(["density"], {"ink":pixels})[0]
            if result.shape != (1,1,1,1):
                raise RuntimeError("unexpected output shape")
            value = float(result.item())
            if not math.isfinite(value) or not 0 <= value <= 1:
                raise RuntimeError("invalid density output")
            # Independent CPU arithmetic is the oracle for this fixed graph,
            # not a substitute for actual runtime execution.
            if not math.isclose(value, float(pixels.mean()), abs_tol=1e-5):
                raise RuntimeError("output failed independent arithmetic check")
            attempts.append({"backend":backend,"outcome":"inference_passed",
                             "elapsed_ms":round((time.monotonic()-started)*1000,3)})
            return value, backend, attempts
        except Exception:
            attempts.append({"backend":backend,"outcome":"inference_failed"})
    raise RuntimeError("all configured runtime providers failed")


def network_snapshot():
    interfaces = sorted(name for _, name in socket.if_nameindex())
    if interfaces != ["lo"]:
        raise RuntimeError("isolated network namespace required")
    # Verify kernel interface inventory and packet counters, not a caller claim.
    rows = {}
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        name, counters = line.split(":", 1)
        rows[name.strip()] = int(counters.split()[9])  # TX packets
    if set(rows) != {"lo"}:
        raise RuntimeError("unexpected interface")
    return rows


def verify_no_route():
    # TEST-NET-1 is reserved for documentation; in a namespace with no external
    # interface the connection fails locally, rather than hitting any service.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        try:
            s.connect(("192.0.2.1",443))
        except OSError:
            return True
    raise RuntimeError("unexpected external route")


def run_page(path, page, preferred, isolated=True):
    before = network_snapshot() if isolated else None
    if isolated:
        verify_no_route()
    model = verified_model()
    data = read_pdf(path)
    pixels, count = rasterize(data, page)
    density, backend, attempts = infer(model, pixels, preferred)
    after = network_snapshot() if isolated else None
    return {"source_sha256":hashlib.sha256(data).hexdigest(),
            "model_sha256":MODEL_SHA256,"page":page,"page_count":count,
            "ink_density":density,"effective_backend":backend,"attempts":attempts,
            "runtime_version":ort.__version__,"network_isolation":{
                "checked":isolated,"interfaces":["lo"] if isolated else None,
                "external_route_denied":True if isolated else None,
                "observed_nonloopback_tx_packets":0 if isolated else None,
                "loopback_tx_before":before["lo"] if isolated else None,
                "loopback_tx_after":after["lo"] if isolated else None},
            "fips_validated":False,"ocr_performed":False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("pdf")
    p.add_argument("--page", type=int, default=1)
    p.add_argument("--backend", choices=ORDERS, default="tensorrt")
    p.add_argument("--require-fips",action="store_true")
    args = p.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    if args.require_fips:
        print("No validated FIPS module attested; refusing request", file=sys.stderr)
        return 2
    try:
        result = run_page(args.pdf,args.page,args.backend)
        print(json.dumps(result,allow_nan=False,separators=(",",":")))
    except Exception:
        print("Appliance probe refused or failed",file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
