#!/usr/bin/env python3
"""Bounded single-column upright page OCR with official PP-OCRv6 detection."""
import argparse
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from recognize import LANGUAGES, MAX_LANGUAGES, MAX_PIXELS, parse_pgm
from recognize_line import read_pinned, ROOT

DETECTOR = "PP-OCRv6_small_det_onnx"
MAX_SIDE = 960
MAX_CANDIDATES = 256
MAX_LINES = 12
PAGE_TIMEOUT = 75


def merge_lines(boxes, width, height):
    """Join nearby same-baseline regions; refuse ambiguous reading order."""
    if not 1 <= len(boxes) <= MAX_CANDIDATES:
        raise ValueError("empty or oversized detector candidate count")
    if any(len(b) != 4 or not (0 <= b[0] < b[2] <= width and 0 <= b[1] < b[3] <= height)
           for b in boxes):
        raise ValueError("invalid detection rectangle")
    groups = []
    for box in sorted(boxes, key=lambda b: (b[1]+b[3], b[0])):
        x0, y0, x1, y1 = box
        matches = []
        for i, (a, b, c, d) in enumerate(groups):
            overlap = min(y1, d) - max(y0, b)
            if overlap >= min(y1-y0, d-b)*0.5:
                matches.append(i)
        if len(matches) > 1:
            raise ValueError("ambiguous overlapping text rows")
        if matches:
            i = matches[0]
            a, b, c, d = groups[i]
            gap = max(0, max(a, x0)-min(c, x1))
            if gap > 2 * max(y1-y0, d-b):
                raise ValueError("multiple widely separated text columns")
            groups[i] = (min(x0, a), min(y0, b), max(x1, c), max(y1, d))
        else:
            groups.append(box)
    ordered = sorted(groups, key=lambda b: (b[1], b[0]))
    if not 1 <= len(ordered) <= MAX_LINES:
        raise ValueError("empty or oversized page line count")
    for i, (x0, y0, x1, y1) in enumerate(ordered):
        if not 0 <= x0 < x1 <= width or not 0 <= y0 < y1 <= height:
            raise ValueError("invalid detection rectangle")
        if x1-x0 < y1-y0 or (i and y0 < ordered[i-1][3] and
                              min(y1, ordered[i-1][3])-y0 > min(y1-y0, ordered[i-1][3]-ordered[i-1][1])*0.10):
            raise ValueError("unsupported vertical or intersecting lines")
    return ordered


def regions(prob, source_width, source_height, thresh, score_floor, unclip):
    """Extract bounded axis-aligned DB regions and map to source coordinates."""
    import cv2
    import numpy as np

    if (prob.ndim != 2 or not 1 <= max(prob.shape) <= MAX_SIDE
            or not np.isfinite(prob).all() or prob.min() < 0 or prob.max() > 1.0001):
        raise ValueError("invalid detection probability map")
    hh, ww = prob.shape
    contours, _ = cv2.findContours((prob >= thresh).astype(np.uint8), cv2.RETR_EXTERNAL,
                                   cv2.CHAIN_APPROX_SIMPLE)
    if len(contours) > MAX_CANDIDATES:
        raise ValueError("too many detector candidates")
    boxes = []
    for contour in contours:
        area = cv2.contourArea(contour)
        perimeter = cv2.arcLength(contour, True)
        x, y, w, h = cv2.boundingRect(contour)
        if min(w, h) < 3 or area < 8 or perimeter <= 0:
            continue
        mask = np.zeros((h, w), dtype=np.uint8)
        cv2.drawContours(mask, [contour - np.array([[[x,y]]], dtype=contour.dtype)], -1, 1, -1)
        if float(cv2.mean(prob[y:y+h,x:x+w], mask=mask)[0]) < score_floor:
            continue
        # This deliberately supports upright horizontal text only; no rotated
        # min-area box or polygon restoration is claimed.
        corners = cv2.boxPoints(cv2.minAreaRect(contour))
        edges = [corners[(i+1)%4]-corners[i] for i in range(4)]
        edge = max(edges, key=lambda e: float(e@e))
        if w > 2*h and abs(float(edge[1])) > 0.25 * abs(float(edge[0])):
            raise ValueError("rotated text is not supported")
        pad = max(2, math.ceil(area * unclip/perimeter))
        # Expand in detector pixels and translate back to original pixel space.
        boxes.append((max(0, math.floor((x-pad)*source_width/ww)),
                      max(0, math.floor((y-pad)*source_height/hh)),
                      min(source_width, math.ceil((x+w+pad)*source_width/ww)),
                      min(source_height, math.ceil((y+h+pad)*source_height/hh))))
    return merge_lines(boxes, source_width, source_height)


def detect(image, models):
    import cv2
    import numpy as np
    import onnxruntime as ort
    import yaml

    cv2.setNumThreads(1)
    parse_pgm(image)
    _, dims, _, pixels = image.split(b"\n", 3)
    w, h = map(int, dims.split())
    directory = models / DETECTOR
    entry = json.loads((ROOT / "onnx-models.json").read_text())[DETECTOR]
    model = read_pinned(directory/"inference.onnx", entry["sha256"]["inference.onnx"], 32*1024*1024)
    config = yaml.safe_load(read_pinned(directory/"inference.yml", entry["sha256"]["inference.yml"], 256*1024))
    post = config["PostProcess"]
    if post["name"] != "DBPostProcess":
        raise ValueError("unsupported detector config")
    # The official model declares ImageNet normalization. Use explicit numeric
    # constants instead of evaluating expressions from a model config.
    scale = min(1, MAX_SIDE / max(w,h))
    dw = min(MAX_SIDE, max(32, round(w*scale/32)*32))
    dh = min(MAX_SIDE, max(32, round(h*scale/32)*32))
    raster = np.frombuffer(pixels, dtype=np.uint8).reshape(h,w)
    gray = cv2.resize(raster, (dw,dh), interpolation=cv2.INTER_LINEAR).astype(np.float32)/255.
    tensor = (gray[None,None,:,:] - np.array([.485,.456,.406],dtype=np.float32)[None,:,None,None])
    tensor /= np.array([.229,.224,.225],dtype=np.float32)[None,:,None,None]
    ort.set_default_logger_severity(3)
    ort.disable_telemetry_events()
    options = ort.SessionOptions()
    options.intra_op_num_threads = options.inter_op_num_threads = 1
    options.log_severity_level = 3
    session = ort.InferenceSession(model, sess_options=options, providers=["CPUExecutionProvider"])
    inputs, outputs = session.get_inputs(), session.get_outputs()
    if len(inputs)!=1 or inputs[0].name!="x" or inputs[0].type!="tensor(float)" or len(outputs)!=1:
        raise ValueError("unexpected detection model contract")
    maps = session.run(None, {"x":tensor})[0]
    if maps.shape != (1,1,dh,dw):
        raise ValueError("unexpected detection output extent")
    return {"detector":DETECTOR, "detector_revision":entry["revision"],
            "source_width":w,"source_height":h,
            "boxes":regions(maps[0,0],w,h,post["thresh"],post["box_thresh"],post["unclip_ratio"])}


def bounded_call(command, image, seconds):
    if seconds <= 0:
        raise ValueError("page processing deadline exceeded")
    env = {"LANG":"C.UTF-8","PATH":"/usr/bin:/bin","OMP_NUM_THREADS":"1",
           "OPENBLAS_NUM_THREADS":"1","PYTHONPATH":os.environ.get("PYTHONPATH","")}
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True, env=env) as proc:
        try:
            stdout, _ = proc.communicate(image, timeout=seconds)
        except subprocess.TimeoutExpired:
            # Include any nested recognizer process, not just the wrapper.
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            raise ValueError("page child process exceeded deadline") from None
        if proc.returncode or len(stdout)>1024*1024:
            raise ValueError("page child process did not return supported output")
    return json.loads(stdout)


def page(image, models, tessdata, languages, timeout=PAGE_TIMEOUT, lexicon=None):
    from PIL import Image

    if (not 1 <= len(languages) <= MAX_LANGUAGES or len(set(languages))!=len(languages)
            or not set(languages)<=LANGUAGES):
        raise ValueError("invalid language hints")
    deadline = time.monotonic()+min(PAGE_TIMEOUT, timeout)
    result = bounded_call(["/usr/bin/prlimit","--cpu=20:20","--as=2147483648:2147483648",
                           "--core=0:0","--",sys.executable,str(Path(__file__).resolve()),
                           "--onnx-models",str(models),"--detect-worker"],image,min(25,deadline-time.monotonic()))
    _, dims, _, pixels = image.split(b"\n",3)
    w,h=map(int,dims.split())
    if result["source_width"]!=w or result["source_height"]!=h:
        raise ValueError("detector source dimensions differ")
    boxes=merge_lines(result.pop("boxes"),w,h)
    source=Image.frombytes("L",(w,h),pixels)
    lines=[]
    for box in boxes:
        crop=source.crop(tuple(box))
        data=f"P5\n{crop.width} {crop.height}\n255\n".encode()+crop.tobytes()
        cmd=[sys.executable,str(ROOT/"recognize_line.py"),"--onnx-models",str(models),"--models",str(tessdata)]
        for language in languages:
            cmd.extend(["--language",language])
        if lexicon is not None:
            cmd.extend(["--lexicon",str(lexicon)])
        item=bounded_call(cmd,data,min(55,deadline-time.monotonic()))
        lines.append({"bbox_xyxy":box,"text":item["text"],"engine":item["engine"],
                      "fallback_reason":item["fallback_reason"],"lexicon_status":item["lexicon_status"]})
    result["lines"]=lines
    result["text"]="\n".join(item["text"] for item in lines)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--onnx-models",type=Path,required=True)
    parser.add_argument("--models",type=Path)
    parser.add_argument("--language",choices=sorted(LANGUAGES),action="append")
    parser.add_argument("--lexicon",type=Path)
    parser.add_argument("--detect-worker",action="store_true",help=argparse.SUPPRESS)
    args=parser.parse_args()
    try:
        image=parse_pgm(sys.stdin.buffer.read(MAX_PIXELS+64))
        if args.detect_worker:
            result=detect(image,args.onnx_models)
        else:
            if not args.models or not args.language:
                parser.error("models and language are required")
            result=page(image,args.onnx_models,args.models,args.language,lexicon=args.lexicon)
        print(json.dumps(result,ensure_ascii=False))
        return 0
    except Exception:
        print("Local page OCR failed or encountered unsupported layout.",file=sys.stderr)
        return 1


if __name__=="__main__":
    sys.exit(main())
