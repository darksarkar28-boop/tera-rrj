#!/usr/bin/env python3
"""Bounded local handwritten-line recognition using the pinned Paddle CTC model."""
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
import unicodedata

REVISION = "b70df217f4fd99d14f970bad092cebe7d74cc4d1"
PINS = {"inference.onnx": ("d9dc333c9c7b042c6dffb8e33d72b6f65c9c1d463d0a3c2f78174fea55e94752", 84503027),
        "inference.yml": ("2c719dba044c4e2228aef8ff92f5f575394d75d24c16de096a33b7cfd902f66d", 148345)}
DOMAINS = ("clinical_rx", "legal_signed", "rural_form")
MAX_PIXELS = 2_000_000
MAX_WIDTH = 1600
MAX_LEXICON_BYTES = 8192
REVIEW_THRESHOLD = .75


def read_pinned(path, digest, size):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != size:
            raise ValueError("invalid model artifact")
        data = source.read(size + 1)
    if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("model artifact checksum mismatch")
    return data


def parse_pgm(data):
    fields = data.split(b"\n", 3)
    if len(fields) != 4 or fields[0] != b"P5" or fields[2] != b"255":
        raise ValueError("expected strict binary 8-bit grayscale PGM")
    if not re.fullmatch(rb"[1-9][0-9]{0,4} [1-9][0-9]{0,4}", fields[1]):
        raise ValueError("invalid raster dimensions")
    width, height = map(int, fields[1].split())
    if not (8 <= height <= 768 and 8 <= width <= 4096
            and width*height <= MAX_PIXELS and len(fields[3]) == width*height):
        raise ValueError("invalid raster size")
    return width, height, fields[3]


def edit_distance(reference, predicted):
    previous = list(range(len(predicted)+1))
    for i, a in enumerate(reference, 1):
        current = [i]
        for j, b in enumerate(predicted, 1):
            current.append(min(previous[j]+1, current[-1]+1, previous[j-1]+(a != b)))
        previous = current
    return previous[-1]


def word_error(reference, prediction):
    """Independent NFC/whitespace WER; insertions may exceed 100 percent."""
    ref = unicodedata.normalize("NFC", reference).split()
    pred = unicodedata.normalize("NFC", prediction).split()
    if not ref or len(ref)>512 or len(pred)>1024:
        raise ValueError("invalid benchmark reference or prediction")
    return edit_distance(ref, pred), len(ref)


def load_lexicon(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_LEXICON_BYTES:
            raise ValueError("invalid lexicon")
        raw = source.read(MAX_LEXICON_BYTES + 1)
    if len(raw) != info.st_size:
        raise ValueError("lexicon changed")
    phrases = json.loads(raw)
    if (not isinstance(phrases, list) or not 1 <= len(phrases) <= 32
            or any(not isinstance(s,str) or not 1 <= len(s) <= 64 or not s.isprintable()
                   or s != unicodedata.normalize("NFC",s.strip()) for s in phrases)
            or len(set(phrases)) != len(phrases)):
        raise ValueError("invalid lexicon")
    return phrases


def ctc_log_mass(probs, tokens):
    """Exact log-sum of CTC alignments, including blank/repeated-token rules."""
    import numpy as np
    if not tokens or len(tokens) > probs.shape[0]:
        return -math.inf
    states = np.zeros(2*len(tokens)+1,dtype=np.int64)
    states[1::2] = tokens
    skip = np.zeros(len(states),dtype=bool)
    skip[2:] = (states[2:] != 0) & (states[2:] != states[:-2])
    with np.errstate(divide="ignore"):
        log_probs = np.log(probs[:,states].astype(np.float64))
    prev = np.full(len(states),-np.inf)
    prev[0] = 0.
    for row in log_probs:
        one = np.r_[-np.inf,prev[:-1]]
        two = np.r_[[-np.inf,-np.inf],prev[:-2]]
        two[~skip] = -np.inf
        prev = np.logaddexp(np.logaddexp(prev,one),two) + row
    return float(np.logaddexp(prev[-1],prev[-2]))


def suggest(probs, alphabet, chosen, text, phrases):
    # Restrict proposals to uniquely tokenizable *nearby* phrases. Clinical
    # and legal strings are never automatically corrected or substituted.
    import collections
    counts = collections.Counter(alphabet)
    index = {c:i for i,c in enumerate(alphabet) if len(c)==1 and counts[c]==1 and i}
    baseline = ctc_log_mass(probs, chosen)
    alternatives = []
    for phrase in phrases:
        if phrase == text or abs(len(phrase)-len(text))>2 or len(text)>64:
            continue
        if not all(c in index for c in phrase) or edit_distance(text,phrase)>2:
            continue
        mass = ctc_log_mass(probs, [index[c] for c in phrase])
        # A suggestion can be returned only when the actual CTC mass is
        # higher than the raw greedy sequence; never a lexicon-only guess.
        if math.isfinite(mass) and mass > baseline + math.log(1.25):
            alternatives.append((mass,phrase))
    alternatives.sort(reverse=True)
    if not alternatives or len(alternatives)>1 and alternatives[0][0]-alternatives[1][0]<math.log(1.25):
        return None
    return alternatives[0][1]


def recognize(data, models, domain, phrases):
    import numpy as np
    import onnxruntime as ort
    import yaml
    from PIL import Image, ImageChops

    width,height,pixels = parse_pgm(data)
    model,config = [read_pinned(models/name,*pin) for name,pin in PINS.items()]
    post = yaml.safe_load(config)["PostProcess"]
    if post["name"] != "CTCLabelDecode":
        raise ValueError("unexpected decoder")
    alphabet = [""] + post["character_dict"] + [" "]
    if len(alphabet)!=18385 or any(not isinstance(c,str) for c in alphabet):
        raise ValueError("unexpected alphabet")

    raster = Image.frombytes("L",(width,height),pixels)
    bbox = ImageChops.invert(raster).point(lambda x:255 if x>48 else 0).getbbox()
    base = {"engine":"PP-OCRv5_server_rec_onnx_cpu","model_revision":REVISION,
            "domain":domain,"confidence_kind":"mean_ctc_token_probability_uncalibrated",
            "wer_percent":None,"sla_met":False,"lexicon_suggestion":None}
    if bbox is None:
        return {**base,"text":None,"mean_token_probability":0.,"review_required":True,
                "review_reason":"blank_or_illegible"}
    x0,y0,x1,y1 = bbox
    crop = raster.crop((max(0,x0-4),max(0,y0-4),min(width,x1+4),min(height,y1+4)))
    w = math.ceil(crop.width*48/crop.height)
    if not 1<=w<=MAX_WIDTH:
        return {**base,"text":None,"mean_token_probability":0.,"review_required":True,
                "review_reason":"unsupported_line_geometry"}
    values = np.asarray(crop.resize((w,48),Image.Resampling.BILINEAR),dtype=np.float32)/127.5-1.
    tensor = np.zeros((1,3,48,max(320,w)),dtype=np.float32)
    tensor[:,:,:,:w] = values
    ort.set_default_logger_severity(3)
    ort.disable_telemetry_events()
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.inter_op_num_threads = 1
    opts.log_severity_level = 3
    session = ort.InferenceSession(model,sess_options=opts,providers=["CPUExecutionProvider"])
    ins,outs = session.get_inputs(),session.get_outputs()
    if len(ins)!=1 or ins[0].name!="x" or ins[0].type!="tensor(float)" or len(outs)!=1 or outs[0].type!="tensor(float)":
        raise ValueError("model contract mismatch")
    pred = session.run(None,{"x":tensor})[0]
    if (pred.ndim!=3 or pred.shape[0]!=1 or pred.shape[2]!=len(alphabet)
            or not 0<pred.shape[1]<=800 or not np.isfinite(pred).all()
            or pred.min()<0 or pred.max()>1.0001 or not np.allclose(pred.sum(axis=2),1,atol=.001)):
        raise ValueError("unexpected CTC tensor")
    probs = pred[0]
    argmax = probs.argmax(axis=1)
    selection = [i for i,t in enumerate(argmax) if t and (i==0 or t!=argmax[i-1])]
    tokens = [int(argmax[i]) for i in selection]
    text = unicodedata.normalize("NFC","".join(alphabet[t] for t in tokens).strip())
    if not text or not text.isprintable() or "\ufffd" in text or len(text)>512:
        return {**base,"text":None,"mean_token_probability":0.,"review_required":True,
                "review_reason":"blank_or_illegible"}
    confidence = float(probs[selection,argmax[selection]].mean())
    alternative = suggest(probs,alphabet,tokens,text,phrases) if phrases else None
    reason = ("low_token_probability" if confidence<REVIEW_THRESHOLD else
              "lexicon_alternative" if alternative else
              "clinical_or_legal_review" if domain!="rural_form" else None)
    return {**base,"text":text,"mean_token_probability":confidence,
            "review_required":reason is not None,"review_reason":reason,
            "lexicon_suggestion":alternative}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models",type=Path,required=True)
    parser.add_argument("--domain",choices=DOMAINS,required=True)
    parser.add_argument("--lexicon",type=Path)
    parser.add_argument("--worker",action="store_true",help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        data = sys.stdin.buffer.read(MAX_PIXELS+64)
        parse_pgm(data)
        if args.worker:
            out=recognize(data,args.models,args.domain,load_lexicon(args.lexicon) if args.lexicon else None)
        else:
            command=["/usr/bin/prlimit","--cpu=25:25","--as=3221225472:3221225472","--core=0:0","--",
                     sys.executable,str(Path(__file__).resolve()),"--worker","--models",str(args.models),
                     "--domain",args.domain]
            if args.lexicon:
                command.extend(["--lexicon",str(args.lexicon)])
            result=subprocess.run(command,input=data,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                  timeout=35,check=True,
                                  env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","OMP_NUM_THREADS":"1",
                                       "OPENBLAS_NUM_THREADS":"1","PYTHONPATH":os.environ.get("PYTHONPATH","")})
            if len(result.stdout)>8192:
                raise ValueError("worker response limit")
            out=json.loads(result.stdout)
        print(json.dumps(out,ensure_ascii=False,allow_nan=False))
        return 0
    except Exception:
        print("Local handwriting recognition failed validation or execution.",file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
