"""Independent W3C technique PDF3 smoke: compare complete token stream against tag text.
The tag tree is only read by this evaluator, never passed to the geometry solver.
"""
import collections
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

import reading_order as r

PINNED={
    "word.pdf":"9a3a38c444fa165d2b33af41fb2c90502c52def5c560f5d543afe01d937d6e80",
    "oo.pdf":"0c8cd5c891e4b39f85f3f3ebea00c8aa56db35ce1f6d04f1ff263dac43e1ff3a",
}


def tokens(text):
    return re.findall(r"\w+|[^\w\s]",unicodedata.normalize("NFKC",text))


def evaluate(path):
    source=path.read_bytes()
    assert r.digest(source)==PINNED[path.name]
    # Actual geometry inference first, with no knowledge of tag order.
    result=r.parse_pdf(source,1,"auto")
    assert result["status"]=="ordered_geometric",result.get("reason")
    tag_text=subprocess.run(["/usr/bin/pdfinfo","-struct-text",str(path)],check=True,
                            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,text=True).stdout
    reference=tokens(" ".join(re.findall(r'^\s+"(.*)"\s*$',tag_text,re.M)))
    assert len(reference)>300
    predicted=[];columns=[]
    for line in result["nodes"]:
        seq=tokens(line["text"])
        predicted.extend(seq)
        columns.extend([0 if line["bbox"][0]<.5 else 1]*len(seq))
    missed=sum((collections.Counter(reference)-collections.Counter(predicted)).values())
    extra=sum((collections.Counter(predicted)-collections.Counter(reference)).values())
    # Match repeated words by occurrence order; exact token-stream comparison is stricter.
    positions=collections.defaultdict(collections.deque)
    for i,t in enumerate(reference):positions[t].append(i)
    matches=[(positions[t].popleft(),col) if positions[t] else (-1,col) for t,col in zip(predicted,columns)]
    inversions=sum(a>b for i,(a,_) in enumerate(matches) for b,_ in matches[i+1:] if a>=0 and b>=0)
    cross=sum(a>b for i,(a,c) in enumerate(matches) for b,d in matches[i+1:] if a>=0 and b>=0 and c!=d)
    print(f"W3C {path.name}: {len(result['nodes'])} inferred lines, {len(reference)} reference tokens, "
          f"{missed} missing, {extra} extra, {inversions} occurrence-order inversions, {cross} cross-column inversions, "
          f"method={result['method']}")
    assert predicted==reference and missed==0 and extra==0 and inversions==0 and cross==0
    return len(reference)


if __name__=="__main__":
    directory=Path(sys.argv[1])
    total=sum(evaluate(directory/name) for name in PINNED)
    print(f"Both producer variants exact complete tagged token order: {total} tokens (not independent corpus accuracy).")
