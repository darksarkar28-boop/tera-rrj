"""Bounded source-span dataset validation and deterministic group holdout."""
import hashlib
import json
import math
import random
import re

from ranker import require,sha

IDENT=re.compile(r"[A-Za-z0-9_-]{1,80}")
MAX_DATASET=1024*1024
MIN_SAMPLES=50
MAX_SAMPLES=200


def canonical(obj):
    return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()


def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d)
        d[k]=v
    return d


def parse_candidates(text):
    require(isinstance(text,str) and 1<=len(text)<=2048 and text.isascii())
    candidates=[];offset=0;seen=set()
    for line in text.splitlines(keepends=True):
        require(len(line)<=220)
        raw=line.rstrip("\r\n")
        match=re.fullmatch(r"([A-Za-z][A-Za-z0-9 /_()&-]{0,79}): ([!-~][ -~]{0,119})",raw)
        require(match is not None)
        label,value=match.groups()
        require(label==label.strip() and value==value.strip() and label.lower() not in seen)
        seen.add(label.lower())
        candidates.append({"label":label,"span":[offset+match.start(2),offset+match.end(2)]})
        offset+=len(line)
    require(2<=len(candidates)<=8)
    return candidates


def normalize_template(candidates):
    labels=sorted(re.sub(r"\d+","#",x["label"].lower()) for x in candidates)
    return sha(canonical(labels))


def checked_documents(rows):
    require(isinstance(rows,list) and 1<=len(rows)<=MAX_SAMPLES)
    ids=set();texts=set();templates={};result=[]
    for row in rows:
        require(isinstance(row,dict) and set(row)=={"id","group","text","target_span"})
        ident,group,text,span=row["id"],row["group"],row["text"],row["target_span"]
        require(isinstance(ident,str) and IDENT.fullmatch(ident) and ident not in ids
                and isinstance(group,str) and IDENT.fullmatch(group))
        candidates=parse_candidates(text)
        require(isinstance(span,list) and len(span)==2 and all(type(x) is int for x in span))
        matching=[i for i,c in enumerate(candidates) if c["span"]==span]
        require(len(matching)==1)
        fingerprint=sha(text.replace("\r\n","\n").strip().lower().encode())
        require(fingerprint not in texts)
        template=normalize_template(candidates)
        require(template not in templates or templates[template]==group)
        templates[template]=group
        ids.add(ident);texts.add(fingerprint)
        result.append({"group":group,"id":ident,"candidates":candidates,"target":matching[0],
                       "target_span":span,"template":template,"fingerprint":fingerprint})
    return sorted(result,key=lambda row:row["id"])


def dataset(raw,scope):
    require(len(raw)<=MAX_DATASET)
    manifest=json.loads(raw,object_pairs_hook=unique)
    require(isinstance(manifest,dict) and set(manifest)=={"scope","approval","documents"}
            and manifest["scope"]==scope and manifest["approval"] in ("synthetic","operator-approved"))
    docs=checked_documents(manifest["documents"])
    require(MIN_SAMPLES<=len(docs)<=MAX_SAMPLES)
    return docs


def split(docs):
    groups=sorted({d["group"] for d in docs},key=lambda g:hashlib.sha256(("R34-F64-holdout-v1:"+g).encode()).digest())
    require(len(groups)>=5)
    goal=math.ceil(len(docs)*0.2)
    held=set()
    for group in groups:
        held.add(group)
        if sum(d["group"] in held for d in docs)>=goal:
            break
    train=[d for d in docs if d["group"] not in held]
    test=[d for d in docs if d["group"] in held]
    require(len(train)>=40 and len(test)>=10 and 0.2<=len(test)/len(docs)<=0.5)
    require(not {d["template"] for d in train}&{d["template"] for d in test})
    require(not {d["fingerprint"] for d in train}&{d["fingerprint"] for d in test})
    require(not {d["group"] for d in train}&{d["group"] for d in test})
    return train,test


def row(group,i,labels,target,seed):
    rng=random.Random(seed+i)
    values=[f"{seed+i*3+j+10}.00" for j in range(len(labels))]
    entries=list(zip(labels,values))
    rng.shuffle(entries)
    text="\n".join(f"{label}: {value}" for label,value in entries)
    desired=next(c for c in parse_candidates(text) if c["label"]==target)
    return {"id":f"{group}-{i:03d}","group":group,"text":text,"target_span":desired["span"]}


def source_documents():
    """Generic synthetic pre-adaptation amount-due task head corpus."""
    specs=[
        ("total",["Total due","Tax amount","Subtotal"]),
        ("due",["Amount due","Tax charge","Gross amount"]),
        ("balance",["Balance due","Shipping fee","Invoice date"]),
        ("pay",["Total payable","VAT amount","Discount value"]),
    ]
    return checked_documents([row("source-"+g,i,labels,labels[0],1000+100*k)
                              for k,(g,labels) in enumerate(specs) for i in range(12)])


def synthetic_documents(scope="synthetic-a"):
    specs=[
      ["Settlement value","Total due","Tax value"],
      ["Settlement value net","Total due","Discount amount"],
      ["Settlement value local","Total due","VAT amount"],
      ["Settlement value final","Total due","Freight amount"],
      ["Settlement value adjusted","Total due","Service charge"],
    ]
    return {"scope":scope,"approval":"synthetic",
            "documents":[row(f"tenant-template-{k}",i,labels,labels[0],5000+k*100)
                         for k,labels in enumerate(specs) for i in range(10)]}
