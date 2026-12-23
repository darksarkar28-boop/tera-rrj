"""Pinned BERT-tiny task ranker and real rank-4 LoRA on its query/value projections."""
import hashlib
import math
import os
from pathlib import Path
import re
import stat
import time

import torch
import torch.nn.functional as F
from safetensors.torch import load

BASE_REVISION="12e6feda7b005864b03bd5f7f5b6a7d00f24c82e"
BASE_FILES={
    "model.safetensors":("7fb69ad9f6866d8983183c930e33828f326470bf6ad8bbb2ad4ed957a92e9414",17739144),
    "config.json":("508e1f01aae55d73355cbdd82609be2f43ba5a0d3428837adbe56cf8391f8b39",382),
    "vocab.txt":("07eced375cec144d27c900241f3e339478dec958f92fddbc551f295c992038a3",231508),
}
RANK=4
ALPHA=8
HIDDEN=128
SEQ=24
LAYERS=2
HEADS=2
ADAPTER_KEYS=tuple(f"layer.{i}.{p}.{q}" for i in range(LAYERS) for p in ("query","value") for q in ("A","B"))


class Refused(Exception):
    pass


def require(condition):
    if not condition:
        raise Refused("Skill operation refused")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_file(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=limit)
        data=stream.read(limit+1)
        require(len(data)<=limit)
        return data


def base_bytes(root,name):
    digest,size=BASE_FILES[name]
    data=read_file(Path(root)/name,size)
    require(len(data)==size and sha(data)==digest)
    return data


def deterministic():
    torch.set_num_threads(2)
    torch.use_deterministic_algorithms(True)
    torch.manual_seed(20261223)


class TinyBert:
    def __init__(self,root):
        self.weights=load(base_bytes(root,"model.safetensors"))
        base_bytes(root,"config.json")
        words=base_bytes(root,"vocab.txt").decode("utf-8").splitlines()
        require(len(words)==30522 and len(set(words))==len(words))
        self.vocab={word:i for i,word in enumerate(words)}
        require(self.vocab["[PAD]"]==0 and self.vocab["[CLS]"]==101 and self.vocab["[SEP]"]==102)

    def tokenize(self,label):
        # Restricted English ASCII field labels; standard lower-case WordPiece.
        require(isinstance(label,str) and 1<=len(label)<=80 and label.isascii() and label.isprintable())
        tokens=[101]
        for word in re.findall(r"[A-Za-z0-9]+|[^\w\s]|_",label.lower()):
            if word in self.vocab:
                tokens.append(self.vocab[word]);continue
            start=0;pieces=[]
            while start<len(word):
                end=len(word)
                while end>start:
                    sub=word[start:end] if start==0 else "##"+word[start:end]
                    if sub in self.vocab:
                        pieces.append(self.vocab[sub]);break
                    end-=1
                if end==start:
                    pieces=[self.vocab["[UNK]"]];break
                start=end
            tokens.extend(pieces)
        tokens.append(102)
        require(len(tokens)<=SEQ)
        return tokens+[0]*(SEQ-len(tokens))

    def weight(self,name):
        return self.weights["bert."+name]

    def norm(self,x,name):
        return F.layer_norm(x,(HIDDEN,),self.weight(name+".weight"),self.weight(name+".bias"),1e-12)

    def dense(self,x,name,adapter=None,key=None):
        out=F.linear(x,self.weight(name+".weight"),self.weight(name+".bias"))
        if adapter is not None and key is not None:
            out=out+(ALPHA/RANK)*F.linear(F.linear(x,adapter[key+".A"]),adapter[key+".B"])
        return out

    def features(self,tokens,adapter=None):
        size=tokens.shape[-1]
        x=F.embedding(tokens,self.weight("embeddings.word_embeddings.weight"))
        x=x+self.weight("embeddings.position_embeddings.weight")[:size].unsqueeze(0)
        x=x+self.weight("embeddings.token_type_embeddings.weight")[0].view(1,1,HIDDEN)
        x=self.norm(x,"embeddings.LayerNorm")
        mask=tokens.ne(0)[:,None,None,:]
        for i in range(LAYERS):
            p=f"encoder.layer.{i}."
            q=self.dense(x,p+"attention.self.query",adapter,f"layer.{i}.query")
            k=self.dense(x,p+"attention.self.key")
            v=self.dense(x,p+"attention.self.value",adapter,f"layer.{i}.value")
            def heads(x):
                return x.reshape(x.shape[0],size,HEADS,HIDDEN//HEADS).transpose(1,2)
            q,k,v=map(heads,(q,k,v))
            logits=(q@k.transpose(-2,-1))/math.sqrt(HIDDEN//HEADS)
            attn=logits.masked_fill(~mask,-10000.0).softmax(-1)
            context=(attn@v).transpose(1,2).reshape(x.shape)
            x=self.norm(x+self.dense(context,p+"attention.output.dense"),p+"attention.output.LayerNorm")
            mid=F.gelu(self.dense(x,p+"intermediate.dense"),approximate="none")
            x=self.norm(x+self.dense(mid,p+"output.dense"),p+"output.LayerNorm")
        return torch.tanh(self.dense(x[:,0,:],"pooler.dense"))

    def batch(self,docs):
        max_candidates=max(len(x["candidates"]) for x in docs)
        tokens=[];valid=[];targets=[]
        for doc in docs:
            seq=[self.tokenize(c["label"]) for c in doc["candidates"]]
            count=len(seq)
            tokens.append(seq+[[101,102]+[0]*(SEQ-2)]*(max_candidates-count))
            valid.append([True]*count+[False]*(max_candidates-count))
            targets.append(doc.get("target",0))
        return torch.tensor(tokens),torch.tensor(valid),torch.tensor(targets)

    def scores(self,docs,head,adapter=None):
        tokens,valid,_=self.batch(docs)
        features=self.features(tokens.flatten(0,1),adapter).reshape(*tokens.shape[:2],HIDDEN)
        scores=F.linear(features,head["weight"],head["bias"]).squeeze(-1)
        return scores.masked_fill(~valid,-1e9)


def init_adapter():
    adapter={}
    for i in range(LAYERS):
        for p in ("query","value"):
            adapter[f"layer.{i}.{p}.A"]=torch.nn.Parameter(torch.randn(RANK,HIDDEN)*0.02)
            adapter[f"layer.{i}.{p}.B"]=torch.nn.Parameter(torch.zeros(HIDDEN,RANK))
    return adapter


def train_head(model,source):
    """Source-task head training on a separate, fixed generic synthetic corpus."""
    tokens,valid,targets=model.batch(source)
    with torch.no_grad():
        feats=model.features(tokens.flatten(0,1)).reshape(*tokens.shape[:2],HIDDEN)
    head={"weight":torch.nn.Parameter(torch.zeros(1,HIDDEN)),"bias":torch.nn.Parameter(torch.zeros(1))}
    optim=torch.optim.Adam(head.values(),lr=0.03)
    for _ in range(100):
        scores=F.linear(feats,head["weight"],head["bias"]).squeeze(-1).masked_fill(~valid,-1e9)
        loss=F.cross_entropy(scores,targets)
        require(torch.isfinite(loss).item())
        optim.zero_grad();loss.backward();optim.step()
    return {k:v.detach().clone() for k,v in head.items()}


def train_lora(model,head,training,cancelled=lambda:False):
    """Only the Q/V low-rank matrices receive gradients; all base/head weights frozen."""
    adapter=init_adapter()
    optim=torch.optim.Adam(adapter.values(),lr=0.01)
    generator=torch.Generator().manual_seed(20261223)
    deadline=time.monotonic()+120
    for epoch in range(24):
        require(not cancelled() and time.monotonic()<deadline)
        for start in range(0,len(training),8):
            require(not cancelled() and time.monotonic()<deadline)
            if start==0:
                permutation=torch.randperm(len(training),generator=generator).tolist()
            batch=[training[i] for i in permutation[start:start+8]]
            _,_,targets=model.batch(batch)
            scores=model.scores(batch,head,adapter)
            loss=F.cross_entropy(scores,targets)
            require(torch.isfinite(loss).item())
            optim.zero_grad();loss.backward()
            torch.nn.utils.clip_grad_norm_(list(adapter.values()),max_norm=1)
            optim.step()
    result={k:v.detach().contiguous().clone() for k,v in adapter.items()}
    require(all(torch.isfinite(v).all().item() for v in result.values()))
    require(any(torch.count_nonzero(v).item()>0 for k,v in result.items() if k.endswith(".B")))
    require(all(v.grad is None for v in model.weights.values()) and all(v.grad is None for v in head.values()))
    return result


def predictions(model,docs,head,adapter=None):
    result=[]
    with torch.no_grad():
        for start in range(0,len(docs),8):
            batch=docs[start:start+8]
            selections=model.scores(batch,head,adapter).argmax(-1).tolist()
            result.extend([d["candidates"][i]["span"] for d,i in zip(batch,selections)])
    return result


def validate_parameters(head,adapter):
    require(set(head)=={"weight","bias"} and tuple(head["weight"].shape)==(1,HIDDEN)
            and tuple(head["bias"].shape)==(1,))
    require(set(adapter)==set(ADAPTER_KEYS))
    for key,tensor in adapter.items():
        require(tuple(tensor.shape)==((RANK,HIDDEN) if key.endswith(".A") else (HIDDEN,RANK)))
    require(all(t.dtype==torch.float32 and torch.isfinite(t).all().item()
                for t in [*head.values(),*adapter.values()]))
