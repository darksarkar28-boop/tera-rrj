#!/usr/bin/env python3
"""Actual local Paddle formula-image recognition followed by limited symbolic validation."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

REVISION="0572450e501be9eb1b1cdb7e00fccf4b22fab4df"
PINS={
    "inference.json":(504505,"2c8fc31a94d461a7325fe06e8cbaa5db6c5658c490f74d3d6116defe8c859d6f"),
    "inference.pdiparams":(231675001,"b6392296d16e2a9f414c0a751d7ccbd1bd9d8272b68aab72df1d3875f35a7489"),
    "inference.yml":(2244559,"08b21c2d255041008266b8fb947758e9731eafff191568af21da5a4b9c9dd5a0"),
}
MAX_PIXELS=2_000_000
MAX_OUTPUT=16384
MAX_TOKENS=256
SIZE=384


def parse_pgm(raw):
    m=re.match(rb"P5\n([1-9][0-9]{0,4}) ([1-9][0-9]{0,4})\n255\n",raw)
    if not m:
        raise ValueError("expected strict P5 grayscale raster")
    w,h=map(int,m.groups())
    if not 8<=w<=4096 or not 8<=h<=2048 or w*h>MAX_PIXELS or len(raw)-m.end()!=w*h:
        raise ValueError("invalid raster bounds")
    return w,h,raw[m.end():]


def verified_file(path, expected, resources):
    size,digest=expected
    stream=resources.enter_context(os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb"))
    st=os.fstat(stream.fileno())
    if not stat.S_ISREG(st.st_mode) or st.st_size!=size or hashlib.file_digest(stream,"sha256").hexdigest()!=digest:
        raise ValueError("model integrity failure")
    stream.seek(0)
    return stream


def preprocess(raw):
    import numpy as np
    from PIL import Image,ImageOps
    w,h,pixels=parse_pgm(raw)
    im=Image.frombytes("L",(w,h),pixels)
    a=np.asarray(im)
    lo,hi=int(a.min()),int(a.max())
    if hi-lo<32:
        raise ValueError("blank or low-contrast formula")
    # Equivalent grayscale path for the official UniMERNet preprocessing:
    # crop thresholded ink, resize aspect preserving, center pad to 384,
    # normalize with the model's fixed mean/std; single channel.
    normalized=(a.astype(np.float32)-lo)/(hi-lo)*255
    yy,xx=np.where(normalized<200)
    if not len(xx):
        raise ValueError("no formula ink")
    im=im.crop((int(xx.min()),int(yy.min()),int(xx.max())+1,int(yy.max())+1))
    w,h=im.size
    scale=min(SIZE/w,SIZE/h)
    im=im.resize((max(1,int(w*scale)),max(1,int(h*scale))),Image.Resampling.BILINEAR)
    w,h=im.size
    left,top=(SIZE-w)//2,(SIZE-h)//2
    im=ImageOps.expand(im,(left,top,SIZE-w-left,SIZE-h-top),fill=0)
    return ((np.asarray(im,dtype=np.float32)/255.-np.float32(.7931))/np.float32(.1738))[None,None,:,:]


def decode_ids(raw,tokenizer):
    import numpy as np
    if raw.ndim!=2 or raw.shape[0]!=1 or raw.dtype.kind not in "iu" or not 1<=raw.shape[1]<=1024:
        raise ValueError("unexpected model output")
    ids=[int(x) for x in raw[0]]
    if 2 not in ids:
        raise ValueError("model did not reach EOS")
    ids=ids[:ids.index(2)]
    # The exported graph emits initial BOS tokens and may contain a tail
    # after its first EOS. Reject unknown IDs, non-leading BOS/pad and oversize.
    while ids and ids[0]==0:
        ids.pop(0)
    if not 1<=len(ids)<=MAX_TOKENS or any(i<4 or i>=tokenizer.get_vocab_size() for i in ids):
        raise ValueError("unsupported or incomplete formula token sequence")
    text=tokenizer.decode(ids,skip_special_tokens=True).strip()
    if not text or len(text.encode())>4096 or "\ufffd" in text or not text.isprintable():
        raise ValueError("invalid formula text")
    return text,len(ids)


def recognize(raw,models):
    # All imports and native model execution occur inside the bounded worker.
    try:
        import paddle
        from paddle.inference import Config,create_predictor
        import yaml
        from tokenizers import Tokenizer
        from symbolic import analyze
    except (ImportError, OSError) as exc:
        raise RuntimeError("runtime_import") from exc
    x=preprocess(raw)
    with ExitStack() as resources:
        directory=Path(resources.enter_context(tempfile.TemporaryDirectory(prefix="f49-verified-")))
        files={name:verified_file(models/name,pin,resources) for name,pin in PINS.items()}
        # Use the already verified descriptors; immutable underlying files
        # and runtime directory remain the operator's responsibility.
        for name in ("inference.json","inference.pdiparams"):
            (directory/name).symlink_to(f"/proc/self/fd/{files[name].fileno()}")
        cfg=yaml.safe_load(files["inference.yml"].read())
        if cfg["Global"]["model_name"]!="PP-FormulaNet-S" or cfg["PostProcess"]["name"]!="UniMERNetDecode":
            raise ValueError("unexpected model config")
        tokenizer=Tokenizer.from_str(json.dumps(cfg["PostProcess"]["character_dict"]["fast_tokenizer_file"]))
        config=Config(str(directory/"inference.json"),str(directory/"inference.pdiparams"))
        config.disable_gpu()
        config.set_cpu_math_library_num_threads(2)
        # This exact native Paddle3.0 CPU graph requires these switches;
        # enabling the default IR optimization fails the inference.
        config.disable_mkldnn()
        config.switch_ir_optim(False)
        config.disable_glog_info()
        predictor=create_predictor(config)
        if predictor.get_input_names()!=["x"] or predictor.get_output_names()!=["fetch_name_0"]:
            raise ValueError("unexpected graph contract")
        handle=predictor.get_input_handle("x")
        handle.reshape(x.shape)
        handle.copy_from_cpu(x)
        if predictor.run() is False:
            raise ValueError("inference failed")
        raw_ids=predictor.get_output_handle("fetch_name_0").copy_to_cpu()
        latex,count=decode_ids(raw_ids,tokenizer)
    try:
        symbolic=analyze(latex)
    except ValueError:
        symbolic=None
    # Valid syntax is not proof of image accuracy. Do not execute/render
    # recognized TeX, infer chemicals or silently rewrite raw formula.
    return {"engine":"PP-FormulaNet-S_paddle_cpu","model_revision":REVISION,
            "latex_untrusted":latex,"generation_tokens":count,"symbolic":symbolic,
            "review_required":True,"bleu_score":None,"sla_met":False,
            "review_reason":"source_accuracy_unverified" if symbolic else "unsupported_symbolic_subset"}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models",type=Path,required=True)
    parser.add_argument("--worker",action="store_true",help=argparse.SUPPRESS)
    args=parser.parse_args()
    try:
        raw=sys.stdin.buffer.read(MAX_PIXELS+64)
        parse_pgm(raw)
        if args.worker:
            value=recognize(raw,args.models)
        else:
            with tempfile.TemporaryDirectory(prefix="f49-worker-") as directory:
                command=["/usr/bin/prlimit","--cpu=70:70","--as=6442450944:6442450944",
                         "--fsize=16384:16384","--core=0:0","--",sys.executable,
                         str(Path(__file__).resolve()),"--models",str(args.models),"--worker"]
                with os.fdopen(os.memfd_create("f49-output",os.MFD_CLOEXEC),"w+b") as output:
                    subprocess.run(command,input=raw,stdout=output,stderr=subprocess.DEVNULL,
                                   timeout=90,check=True,
                                   env={"HOME":directory,"TMPDIR":directory,"PATH":"/usr/bin:/bin",
                                        "LANG":"C.UTF-8","OMP_NUM_THREADS":"1","OPENBLAS_NUM_THREADS":"1",
                                        "LD_LIBRARY_PATH":str(Path(sys.base_prefix)/"lib"),
                                        "TOKENIZERS_PARALLELISM":"false","HF_HUB_OFFLINE":"1",
                                        "PYTHONPATH":os.environ.get("PYTHONPATH","")})
                    output.seek(0)
                    data=output.read(MAX_OUTPUT+1)
                if len(data)>MAX_OUTPUT:
                    raise ValueError("output limit")
                value=json.loads(data)
        print(json.dumps(value,ensure_ascii=False,allow_nan=False))
        return 0
    except subprocess.CalledProcessError as exc:
        # Only a process exit code, never native logs or the document.
        print(f"Local formula worker failed (exit {exc.returncode}).",file=sys.stderr)
        return 2
    except RuntimeError:
        if args.worker:
            return 3
        print("Local formula runtime unavailable.",file=sys.stderr)
        return 2
    except Exception:
        print("Local formula recognition failed validation or execution.",file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
