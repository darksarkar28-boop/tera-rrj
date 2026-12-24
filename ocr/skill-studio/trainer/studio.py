"""Operator-scoped local training, signed artifact store and explicit promotion/rollback."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import resource
import stat
import sys
import tempfile
import time

from safetensors.torch import save,load
import dataset as ds
from evaluate import micro_f1
from ranker import (TinyBert,BASE_FILES,BASE_REVISION,ADAPTER_KEYS,RANK,ALPHA,
                    deterministic,read_file,sha,require,Refused,train_head,train_lora,
                    predictions,validate_parameters)

DIGEST=re.compile(r"[0-9a-f]{64}")
TRAINER="bert-tiny-query-value-lora-v1"


def signature(key,scope,kind,body):
    return hmac.new(key,ds.canonical([scope,kind,body]),hashlib.sha256).hexdigest()


def verify_score(score,n):
    require(isinstance(score,dict) and set(score)=={"tp","fp","fn","f1"})
    tp,fp,fn=score["tp"],score["fp"],score["fn"]
    require(all(type(x) is int and 0<=x<=n for x in (tp,fp,fn))
            and tp+fn==n and tp+fp<=n)
    f1=2*tp/(2*tp+fp+fn)
    require(score["f1"]==f1)
    return f1


def gate(report):
    n=report["verified_samples"];held=report["held_out_samples"];trained=report["train_samples"]
    require(all(type(x) is int for x in [n,held,trained])
            and 50<=n<=200 and trained+held==n and trained>=40 and held>=10 and .2<=held/n<=.5)
    baseline=verify_score(report["baseline"],held)
    candidate=verify_score(report["candidate"],held)
    gain=candidate-baseline
    require(report["gain_percentage_points"]==gain*100
            and report["relative_gain_percent"]==(gain/baseline*100 if baseline else None))
    # Conservative local promotion threshold, not an assertion of general production readiness.
    return candidate>=.80 and gain>=.12


class Store:
    def __init__(self,root,scope,key):
        self.root=Path(root)
        require(self.root.is_dir() and stat.S_ISDIR(self.root.lstat().st_mode))
        require(isinstance(scope,str) and ds.IDENT.fullmatch(scope) and len(key)==32)
        self.scope=scope
        self.key=key
        self.scope_key=signature(key,scope,"scope","v1")

    @contextmanager
    def locked(self):
        fd=os.open(self.root/("lock-"+self.scope_key),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def envelope(self,kind,body):
        return ds.canonical({"body":body,"signature":signature(self.key,self.scope,kind,body)})

    def unwrap(self,kind,raw):
        obj=json.loads(raw,object_pairs_hook=ds.unique)
        require(isinstance(obj,dict) and set(obj)=={"body","signature"}
                and isinstance(obj["signature"],str)
                and hmac.compare_digest(obj["signature"],signature(self.key,self.scope,kind,obj["body"])))
        return obj["body"]

    def publish(self,head,adapter,report,fingerprint,cancelled):
        validate_parameters(head,adapter)
        head_bytes=save(head);adapter_bytes=save(adapter)
        require(len(head_bytes)<16384 and len(adapter_bytes)<65536)
        body={"format":TRAINER,"scope_key":self.scope_key,"base_revision":BASE_REVISION,
              "base_model_sha256":BASE_FILES["model.safetensors"][0],
              "vocab_sha256":BASE_FILES["vocab.txt"][0],
              "head_sha256":sha(head_bytes),"adapter_sha256":sha(adapter_bytes),
              "rank":RANK,"alpha":ALPHA,"dataset_fingerprint":fingerprint,
              "report":report,"promotion_gate_passed":gate(report)}
        raw=self.envelope("artifact",body)
        digest=sha(raw)
        with self.locked():
            require(not cancelled())
            dest=self.root/digest
            if dest.exists() or dest.is_symlink():
                self.load(digest)
                return digest,body
            # Staging directory never resolves as active; atomic publish only after all writes.
            staging=Path(tempfile.mkdtemp(prefix=".candidate-",dir=self.root))
            try:
                for name,data in [("head.safetensors",head_bytes),("adapter.safetensors",adapter_bytes),("manifest.json",raw)]:
                    with open(staging/name,"xb") as stream:
                        stream.write(data);stream.flush();os.fsync(stream.fileno())
                dfd=os.open(staging,os.O_DIRECTORY)
                try: os.fsync(dfd)
                finally: os.close(dfd)
                require(not cancelled())
                os.rename(staging,dest)
                self.sync_dir()
            finally:
                if staging.exists():
                    for child in staging.iterdir():
                        child.unlink()
                    staging.rmdir()
        return digest,body

    def sync_dir(self):
        fd=os.open(self.root,os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def load(self,digest):
        require(isinstance(digest,str) and DIGEST.fullmatch(digest))
        root=self.root/digest
        require(stat.S_ISDIR(root.lstat().st_mode))
        raw=read_file(root/"manifest.json",65536)
        require(sha(raw)==digest)
        body=self.unwrap("artifact",raw)
        require(body["format"]==TRAINER and body["scope_key"]==self.scope_key
                and body["base_revision"]==BASE_REVISION and body["base_model_sha256"]==BASE_FILES["model.safetensors"][0]
                and body["vocab_sha256"]==BASE_FILES["vocab.txt"][0]
                and body["rank"]==RANK and body["alpha"]==ALPHA
                and body["promotion_gate_passed"] is gate(body["report"]))
        head_bytes=read_file(root/"head.safetensors",16384)
        adapter_bytes=read_file(root/"adapter.safetensors",65536)
        require(sha(head_bytes)==body["head_sha256"] and sha(adapter_bytes)==body["adapter_sha256"])
        head,adapter=load(head_bytes),load(adapter_bytes)
        validate_parameters(head,adapter)
        return body,head,adapter

    @property
    def pointer(self):
        return self.root/("active-"+self.scope_key+".json")

    def active(self):
        if not self.pointer.exists() and not self.pointer.is_symlink():
            return None
        body=self.unwrap("active",read_file(self.pointer,4096))
        require(set(body)=={"digest","scope_key"} and body["scope_key"]==self.scope_key)
        digest=body["digest"]
        require(digest is None or isinstance(digest,str) and DIGEST.fullmatch(digest))
        return digest

    def promote(self,digest,expected):
        with self.locked():
            require(self.active()==expected)
            if digest is not None:
                body,_,_=self.load(digest)
                require(body["promotion_gate_passed"])
            raw=self.envelope("active",{"digest":digest,"scope_key":self.scope_key})
            fd,name=tempfile.mkstemp(prefix=".pointer-",dir=self.root)
            try:
                with os.fdopen(fd,"wb") as stream:
                    stream.write(raw);stream.flush();os.fsync(stream.fileno())
                os.replace(name,self.pointer)
                self.sync_dir()
            finally:
                if os.path.exists(name): os.unlink(name)
            return {"active":digest}

    def infer(self,model,text):
        active=self.active()
        require(active is not None)
        body,head,adapter=self.load(active)
        require(body["promotion_gate_passed"])
        selection=predictions(model,[{"candidates":ds.parse_candidates(text)}],head,adapter)[0]
        # Exact source substring, never generated content.
        return {"artifact":active,"span":selection,"value":text[selection[0]:selection[1]]}


def train(store,model_root,raw,expected,cancelled=lambda:False):
    require(isinstance(expected,str) and DIGEST.fullmatch(expected) and sha(raw)==expected)
    docs=ds.dataset(raw,store.scope)
    training,held=ds.split(docs)
    source=ds.source_documents()
    require(not {d["template"] for d in docs}&{d["template"] for d in source})
    require(not {d["fingerprint"] for d in docs}&{d["fingerprint"] for d in source})
    require(not cancelled())
    began=time.monotonic()
    deterministic()
    model=TinyBert(model_root)
    head=train_head(model,source)
    # No held-out data enters source-head or adapter training. Fixed epochs/hyperparameters.
    adapter=train_lora(model,head,training,cancelled)
    require(not cancelled())
    references=[d["target_span"] for d in held]
    baseline=micro_f1(predictions(model,held,head),references)
    candidate=micro_f1(predictions(model,held,head,adapter),references)
    gain=candidate["f1"]-baseline["f1"]
    report={"verified_samples":len(docs),"train_samples":len(training),"held_out_samples":len(held),
            "train_groups":len({d["group"] for d in training}),"held_out_groups":len({d["group"] for d in held}),
            "baseline":baseline,"candidate":candidate,
            "gain_percentage_points":gain*100,"relative_gain_percent":gain/baseline["f1"]*100 if baseline["f1"] else None,
            "adapter_trainable_parameters":sum(v.numel() for v in adapter.values()),
            "training_method":"lora","source_task_samples":len(source),
            "training_split_hmac":signature(store.key,store.scope,"train-split",
                [(d["id"],d["group"],d["fingerprint"],d["target_span"]) for d in training]),
            "heldout_split_hmac":signature(store.key,store.scope,"heldout-split",
                [(d["id"],d["group"],d["fingerprint"],d["target_span"]) for d in held])}
    fingerprint=signature(store.key,store.scope,"dataset",expected)
    digest,body=store.publish(head,adapter,report,fingerprint,cancelled)
    return {"artifact":digest,**body["report"],"promotion_gate_passed":body["promotion_gate_passed"],
            "adapter_sha256":body["adapter_sha256"],"head_sha256":body["head_sha256"],
            "elapsed_seconds":round(time.monotonic()-began,3)}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--root",required=True)
    parser.add_argument("--scope",required=True)
    sub=parser.add_subparsers(dest="action",required=True)
    t=sub.add_parser("train")
    t.add_argument("--model",required=True)
    t.add_argument("--dataset",required=True)
    t.add_argument("--expected-dataset-sha256",required=True)
    t.add_argument("--cancel-file")
    p=sub.add_parser("promote")
    p.add_argument("--artifact",required=True)
    p.add_argument("--expected-active",required=True)
    p=sub.add_parser("deactivate")
    p.add_argument("--expected-active",required=True)
    i=sub.add_parser("infer")
    i.add_argument("--model",required=True)
    i.add_argument("--document",required=True)
    args=parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try:
        key=bytes.fromhex(os.environ.pop("R34_SKILL_SIGNING_KEY",""))
        store=Store(args.root,args.scope,key)
        if args.action=="train":
            raw=read_file(args.dataset,ds.MAX_DATASET)
            result=train(store,args.model,raw,args.expected_dataset_sha256,
                         lambda: bool(args.cancel_file and Path(args.cancel_file).exists()))
        elif args.action in ("promote","deactivate"):
            expected=None if args.expected_active=="none" else args.expected_active
            result=store.promote(args.artifact if args.action=="promote" else None,expected)
        else:
            deterministic()
            result=store.infer(TinyBert(args.model),read_file(args.document,2048).decode("ascii"))
        print(ds.canonical(result).decode())
        return 0
    except (Refused,ValueError,TypeError,KeyError,OSError,RuntimeError):
        print("Skill operation refused or failed",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
