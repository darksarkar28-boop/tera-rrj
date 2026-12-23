"""Bounded born-digital PDF reading-order graph using actual Poppler word geometry."""
import argparse
from dataclasses import dataclass
import fcntl
import hashlib
import heapq
import json
import math
import os
import re
import resource
import stat
import statistics
import subprocess
import sys
import time
import unicodedata
import xml.etree.ElementTree as ET

MAX_PDF=16*1024**2
MAX_XML=4*1024**2
MAX_WORDS=4096
MAX_LINES=256
MAX_DEPTH=16
MAX_PAGES=500
EPS=0.75


class Refused(Exception):
    pass


class Ambiguous(Exception):
    pass


def require(ok):
    if not ok:
        raise Refused("Invalid or unsupported PDF/layout")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canon(value):
    return json.dumps(value,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()


@dataclass(frozen=True)
class Line:
    id: str
    box: tuple
    text: str
    words: tuple
    kind: str="text"

    @property
    def x0(self): return self.box[0]
    @property
    def y0(self): return self.box[1]
    @property
    def x1(self): return self.box[2]
    @property
    def y1(self): return self.box[3]
    @property
    def height(self): return self.y1-self.y0
    @property
    def width(self): return self.x1-self.x0
    @property
    def cy(self): return (self.y0+self.y1)/2


def read_pdf(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=MAX_PDF)
        data=stream.read(MAX_PDF+1)
        require(len(data)<=MAX_PDF and data.startswith(b"%PDF-"))
        return data


def seal(data):
    fd=os.memfd_create("reading-order-pdf",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        with os.fdopen(os.dup(fd),"wb") as stream:
            stream.write(data)
        fcntl.fcntl(fd,getattr(fcntl,"F_ADD_SEALS",1033),15)
        return fd
    except BaseException:
        os.close(fd)
        raise


def limits():
    resource.setrlimit(resource.RLIMIT_CPU,(5,5))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,512*1024**2))
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_XML,MAX_XML))
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))


def invoke(program,args,fd,deadline):
    remaining=deadline-time.monotonic()
    require(remaining>0)
    out=os.memfd_create("reading-order-output",os.MFD_CLOEXEC)
    try:
        cmd=["/usr/bin/"+program,*[f"/proc/self/fd/{fd}" if a=="@input" else str(a) for a in args]]
        proc=subprocess.run(cmd,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.DEVNULL,
                            pass_fds=(fd,),env={"PATH":"/usr/bin:/bin","LC_ALL":"C.UTF-8"},
                            preexec_fn=limits,timeout=remaining,check=False)
        require(proc.returncode==0 and os.fstat(out).st_size<=MAX_XML)
        os.lseek(out,0,os.SEEK_SET)
        with os.fdopen(os.dup(out),"rb") as stream:
            return stream.read(MAX_XML+1)
    finally:
        os.close(out)


def localname(tag):
    return tag.rsplit("}",1)[-1]


def box_of(word,width,height):
    b=tuple(float(word.attrib[k]) for k in ("xMin","yMin","xMax","yMax"))
    require(all(math.isfinite(x) for x in b)
            and 0<=b[0]<b[2]<=width+EPS and 0<=b[1]<b[3]<=height+EPS)
    return (b[0],b[1],min(b[2],width),min(b[3],height))


def strong_counts(text):
    l=r=0
    for char in text:
        bidi=unicodedata.bidirectional(char)
        if bidi=="L": l+=1
        elif bidi in ("R","AL"): r+=1
    return l,r


def direction_for(texts,explicit):
    require(explicit in ("auto","ltr","rtl"))
    if explicit!="auto": return explicit
    l,r=map(sum,zip(*(strong_counts(t) for t in texts)))
    if l and r and min(l,r)*3>=max(l,r):
        raise Ambiguous("mixed_page_direction")
    return "rtl" if r>l else "ltr"


def union_box(words):
    return (min(w[0][0] for w in words),min(w[0][1] for w in words),
            max(w[0][2] for w in words),max(w[0][3] for w in words))


def native_geometry(raw,explicit):
    require(len(raw)<=MAX_XML and b"<!ENTITY" not in raw.upper())
    # Poppler emits a fixed XHTML doctype. Never permit arbitrary external/internal entities.
    raw,n=re.subn(rb'<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1\.0 Transitional//EN"\s+"http://www\.w3\.org/TR/xhtml1/DTD/xhtml1-transitional\.dtd">',b"",raw)
    require(n<=1 and b"<!DOCTYPE" not in raw.upper())
    root=ET.fromstring(raw)
    pages=[e for e in root.iter() if localname(e.tag)=="page"]
    require(len(pages)==1)
    page=pages[0]
    width,height=float(page.attrib["width"]),float(page.attrib["height"])
    require(all(math.isfinite(x) and 0<x<=20000 for x in (width,height)))
    native=[];word_count=0
    for line in page.iter():
        if localname(line.tag)!="line": continue
        words=[]
        for elem in line:
            if localname(elem.tag)!="word": continue
            text="".join(elem.itertext()).strip()
            require(text and len(text)<=256 and all(not unicodedata.category(c).startswith("C") or c in "\u200e\u200f\u202a\u202b\u202c\u2066\u2067\u2068\u2069" for c in text))
            words.append((box_of(elem,width,height),text))
            word_count+=1
            require(word_count<=MAX_WORDS)
        if words:
            require(len(words)<=256)
            native.append(words)
    if not native:
        raise Ambiguous("no_text_geometry")
    require(len(native)<=MAX_LINES)
    direction=direction_for([text for words in native for _,text in words],explicit)
    return width,height,direction,native


def parse_xhtml(raw,explicit):
    width,height,direction,native=native_geometry(raw,explicit)
    fragments=[]
    for words in native:
        # Native flows can contain different columns on one baseline. Split on a
        # much larger gap than ordinary word spacing, before any ordering.
        words=sorted(words,key=lambda w:(w[0][0],w[0][1]))
        median=statistics.median(w[0][3]-w[0][1] for w in words)
        parts=[];current=[]
        for word in words:
            if current and word[0][0]-current[-1][0][2]>max(12.0,2.3*median):
                parts.append(current);current=[]
            current.append(word)
        if current: parts.append(current)
        for part in parts:
            for i,(a,_) in enumerate(part):
                for b,_ in part[i+1:]:
                    if min(a[2],b[2])-max(a[0],b[0])>EPS and min(a[3],b[3])-max(a[1],b[1])>EPS:
                        raise Ambiguous("overlapping_word_geometry")
            l,r=strong_counts(" ".join(w[1] for w in part))
            if l and r:
                raise Ambiguous("mixed_line_bidi")
            order=sorted(part,key=lambda w:w[0][0],reverse=r>l)
            text=" ".join(w[1] for w in order)
            kind="text"
            prefixes={"sidebar:":"sidebar_hint","callout:":"callout_hint","caption:":"caption_hint"}
            for prefix,value in prefixes.items():
                if text.casefold().startswith(prefix):kind=value
            fragments.append((union_box(part),text,tuple(order),kind))
            require(len(fragments)<=MAX_LINES)
    return width,height,direction,identify(merge_markers(fragments,direction))


def identify(fragments):
    # IDs assigned deterministically from geometry; no trust in native flow order.
    fragments=sorted(fragments,key=lambda f:(f[0][1],f[0][0],f[0][3],f[0][2],f[1]))
    return [Line(f"L{i:04d}",box,text,words,kind) for i,(box,text,words,kind) in enumerate(fragments,1)]


def merge_markers(fragments,direction):
    """Attach an explicit bullet/list marker to the same-baseline text fragment."""
    pending=list(fragments)
    for marker in list(fragments):
        if marker not in pending or not re.fullmatch(r"[•●▪◦*-]|[0-9]{1,3}[.)]",marker[1]):continue
        b=marker[0];choices=[]
        for i,other in enumerate(pending):
            if other==marker:continue
            c=other[0]
            overlap=min(b[3],c[3])-max(b[1],c[1])
            height=min(b[3]-b[1],c[3]-c[1])
            gap=(c[0]-b[2]) if direction=="ltr" else (b[0]-c[2])
            if overlap>=0.55*height and 0<=gap<=max(24,2.5*height):
                choices.append((gap,i))
        choices.sort()
        if not choices or len(choices)>1 and choices[1][0]-choices[0][0]<1:
            raise Ambiguous("ambiguous_list_marker")
        _,i=choices[0]
        other=pending[i]
        words=tuple(sorted(marker[2]+other[2],key=lambda w:w[0][0],reverse=direction=="rtl"))
        pending[i]=(union_box(words)," ".join(t for _,t in words),words,other[3])
        pending.remove(marker)
    return pending


def recover_global_gutters(raw,explicit):
    """Conservative recovery for narrow, page-spanning word gutters when native flows merge."""
    width,height,direction,native=native_geometry(raw,explicit)
    words=[w for line in native for w in line]
    intervals=sorted((b[0],b[2]) for b,_ in words)
    gaps=[];end=intervals[0][1]
    for low,high in intervals[1:]:
        if low-end>=2:
            cut=(low+end)/2
            left=[line for line in native if max(b[2] for b,_ in line)<=cut]
            right=[line for line in native if min(b[0] for b,_ in line)>=cut]
            if len(left)>=4 and len(right)>=4:
                l0,l1=min(b[1] for line in left for b,_ in line),max(b[3] for line in left for b,_ in line)
                r0,r1=min(b[1] for line in right for b,_ in line),max(b[3] for line in right for b,_ in line)
                # Support must be vertically overlapping full native lines, not interword whitespace.
                if min(l1,r1)-max(l0,r0)>=.4*min(l1-l0,r1-r0):
                    gaps.append((low-end,cut))
        end=max(end,high)
    if not gaps:
        raise Ambiguous("no_supported_global_word_gutter")
    # Initial implementation deliberately handles one strongly supported page-wide gutter.
    # Ambiguous rival cuts are refused rather than selecting a potentially wrong segmentation.
    gaps.sort(reverse=True)
    if len(gaps)>1:
        raise Ambiguous("multiple_narrow_gutter_candidates")
    _,cut=gaps[0]
    zones=[]
    for part in ([w for w in words if w[0][2]<=cut],[w for w in words if w[0][0]>=cut]):
        require(part)
        rows=[]
        for w in sorted(part,key=lambda x:((x[0][1]+x[0][3])/2,x[0][0])):
            b=w[0]
            if rows:
                row=rows[-1]
                cy=statistics.median((x[0][1]+x[0][3])/2 for x in row)
                ht=statistics.median(x[0][3]-x[0][1] for x in row)
                overlap=min(b[3],cy+ht/2)-max(b[1],cy-ht/2)
                if abs((b[1]+b[3])/2-cy)<=.35*max(ht,b[3]-b[1]) and overlap>=.55*min(ht,b[3]-b[1]):
                    row.append(w);continue
            rows.append([w])
        if len(rows)<4:raise Ambiguous("insufficient_gutter_support")
        fragments=[]
        for row in rows:
            l,r=strong_counts(" ".join(t for _,t in row))
            if l and r:raise Ambiguous("mixed_line_bidi")
            row=tuple(sorted(row,key=lambda w:w[0][0],reverse=r>l))
            for i,(a,_) in enumerate(row):
                for b,_ in row[i+1:]:
                    if min(a[2],b[2])-max(a[0],b[0])>EPS and min(a[3],b[3])-max(a[1],b[1])>EPS:
                        raise Ambiguous("overlapping_word_geometry")
            text=" ".join(t for _,t in row)
            if any(text.casefold().startswith(prefix) for prefix in ("sidebar:","callout:","caption:")):
                raise Ambiguous("anchored_text_requires_regular_geometry")
            fragments.append((union_box(row),text,row,"text"))
        zones.append(fragments)
    all_lines=identify(zones[0]+zones[1])
    left=[x for x in all_lines if x.x1<=cut];right=[x for x in all_lines if x.x0>=cut]
    require(len(left)+len(right)==len(all_lines))
    validate_lines(all_lines,width,height)
    zone_order=(right,left) if direction=="rtl" else (left,right)
    order,edges=join([cut_order(z,direction,width) for z in zone_order],"global_word_gutter_precedence")
    return width,height,direction,all_lines,order,edges


def y_overlap(a,b):
    return min(a.y1,b.y1)-max(a.y0,b.y0)


def x_overlap(a,b):
    return min(a.x1,b.x1)-max(a.x0,b.x0)


def validate_lines(lines,width,height):
    require(0<len(lines)<=MAX_LINES and len({x.id for x in lines})==len(lines))
    for i,line in enumerate(lines):
        require(all(math.isfinite(x) for x in line.box) and 0<=line.x0<line.x1<=width
                and 0<=line.y0<line.y1<=height)
        for other in lines[i+1:]:
            if x_overlap(line,other)>EPS and y_overlap(line,other)>EPS:
                raise Ambiguous("overlapping_line_geometry")


def y_range(lines):
    return min(x.y0 for x in lines),max(x.y1 for x in lines)


def candidate_cuts(lines,median,page_width):
    endpoints=sorted({v for line in lines for v in (line.x0,line.x1)})
    candidates=[]
    seen=set()
    for a,b in zip(endpoints,endpoints[1:]):
        cut=(a+b)/2
        left=[x for x in lines if x.x1<=cut]
        right=[x for x in lines if x.x0>=cut]
        if len(left)<2 or len(right)<2:continue
        left_ids={x.id for x in left};right_ids={x.id for x in right}
        cross=[x for x in lines if x.id not in left_ids|right_ids]
        key=(tuple(x.id for x in left),tuple(x.id for x in right),tuple(x.id for x in cross))
        if key in seen:continue
        seen.add(key)
        gap=min(x.x0 for x in right)-max(x.x1 for x in left)
        if gap<max(12.0,1.25*median,0.018*page_width):continue
        ly,hy=y_range(left);ry,sy=y_range(right)
        overlap=min(hy,sy)-max(ly,ry)
        if overlap<0.25*min(hy-ly,sy-ry):continue
        # Crossing text can be a spanning band only when vertically disjoint
        # from all ordinary column lines. Never cut through overlapping text.
        if any(y_overlap(c,x)>EPS for c in cross for x in left+right):continue
        if any(y_overlap(c,d)>EPS for i,c in enumerate(cross) for d in cross[i+1:]):continue
        candidates.append((gap,min(len(left),len(right)),len(cross),cut,left,right,cross))
    return candidates


def join(groups,reason):
    order=[];edges=[]
    previous=None
    for child,links in groups:
        if not child:continue
        edges.extend(links)
        if previous:
            edges.append((previous[-1].id,child[0].id,reason))
            if previous[0].id!=previous[-1].id:
                edges.append((previous[0].id,child[0].id,"sibling_zone_precedence"))
        order.extend(child)
        previous=child
    return order,edges


def cut_order(lines,direction,page_width,depth=0):
    if not lines:return [],[]
    if depth>MAX_DEPTH:raise Ambiguous("layout_recursion_limit")
    if len(lines)==1:return lines,[]
    median=statistics.median(x.height for x in lines)
    candidates=candidate_cuts(lines,median,page_width)
    if candidates:
        # Widest clear gutter first, then supporting population and fewest spanning lines.
        _,_,_,_,left,right,cross=max(candidates,key=lambda c:(round(c[0],6),c[1],-c[2],-c[3]))
        if not cross:
            sides=(right,left) if direction=="rtl" else (left,right)
            return join([cut_order(x,direction,page_width,depth+1) for x in sides],"column_precedence")
        # Spanning lines partition horizontal bands; columns re-derived in each band.
        pending=left+right;groups=[]
        for spanning in sorted(cross,key=lambda x:(x.y0,x.x0,x.id)):
            above=[x for x in pending if x.y1<=spanning.y0+EPS]
            remaining=[x for x in pending if x.y0>=spanning.y1-EPS]
            if len(above)+len(remaining)!=len(pending):
                raise Ambiguous("ambiguous_spanning_band")
            if above:groups.append(cut_order(above,direction,page_width,depth+1))
            groups.append(([spanning],[]))
            pending=remaining
        if pending:groups.append(cut_order(pending,direction,page_width,depth+1))
        return join(groups,"spanning_band_precedence")
    # No supported column gutter. Split widely separated horizontal bands
    # first; otherwise a single column requires genuinely non-overlapping rows.
    ordered=sorted(lines,key=lambda x:(x.y0,x.y1,x.x0,x.id))
    bands=[];current=[];bottom=-1.0
    for line in ordered:
        if current and line.y0-bottom>max(12.0,1.2*median):
            bands.append(current);current=[];bottom=-1.0
        current.append(line);bottom=max(bottom,line.y1)
    if current:bands.append(current)
    if len(bands)>1:
        return join([cut_order(x,direction,page_width,depth+1) for x in bands],"horizontal_band_precedence")
    for a,b in zip(ordered,ordered[1:]):
        if y_overlap(a,b)>EPS:
            raise Ambiguous("ambiguous_row_or_column")
    return ordered,[(a.id,b.id,"line_flow") for a,b in zip(ordered,ordered[1:])]


def choose_anchor(aside,main,median,page_width):
    candidates=[]
    for line in main:
        if aside.kind=="caption_hint":
            gap=aside.y0-line.y1
            if gap< -EPS or gap>3*median or x_overlap(aside,line)<0.3*min(aside.width,line.width):continue
            score=max(0,gap)+abs((line.x0+line.x1-aside.x0-aside.x1)/2)*.05
        else:
            gap=max(0,aside.x0-line.x1,line.x0-aside.x1)
            if gap>min(page_width*.25,8*median) or y_overlap(aside,line)<=EPS:continue
            score=abs(aside.cy-line.cy)+gap*.15
        candidates.append((score,line.id))
    candidates.sort()
    if not candidates or (len(candidates)>1 and candidates[1][0]-candidates[0][0]<1.0):
        raise Ambiguous("ambiguous_textual_anchor")
    return candidates[0][1]


def toposort(nodes,edges,preferred):
    ids={x.id for x in nodes}
    require(len(ids)==len(nodes))
    rank={key:i for i,key in enumerate(preferred)}
    require(set(rank)==ids and len(preferred)==len(ids))
    outgoing={key:set() for key in ids};degree={key:0 for key in ids}
    for a,b,_ in edges:
        require(a in ids and b in ids and a!=b)
        if b not in outgoing[a]:
            outgoing[a].add(b);degree[b]+=1
    heap=[(rank[key],key) for key in ids if degree[key]==0]
    heapq.heapify(heap);order=[]
    while heap:
        _,key=heapq.heappop(heap);order.append(key)
        for neighbor in sorted(outgoing[key]):
            degree[neighbor]-=1
            if degree[neighbor]==0:heapq.heappush(heap,(rank[neighbor],neighbor))
    require(len(order)==len(ids) and order==preferred)
    return order


def infer_graph(lines,width,height,direction):
    validate_lines(lines,width,height)
    main=[x for x in lines if x.kind=="text"]
    asides=[x for x in lines if x.kind!="text"]
    if not main:raise Ambiguous("no_main_text_flow")
    order,edges=cut_order(main,direction,width)
    median=statistics.median(x.height for x in main)
    anchors={}
    for aside in asides:
        anchor=choose_anchor(aside,main,median,width)
        anchors.setdefault(anchor,[]).append(aside)
    expanded=[]
    for i,line in enumerate(order):
        expanded.append(line)
        # Keep direct primary flow edge plus the anchored detour, not only a chain.
        children=sorted(anchors.get(line.id,[]),key=lambda x:(x.y0,x.x0,x.id))
        if children:
            edges.append((line.id,children[0].id,"textual_anchor"))
            edges.extend((a.id,b.id,"anchored_sibling") for a,b in zip(children,children[1:]))
            if i+1<len(order):edges.append((children[-1].id,order[i+1].id,"resume_main_flow"))
            expanded.extend(children)
    return graph_output(lines,expanded,edges,width,height)


def graph_output(lines,expanded,edges,width,height):
    validate_lines(lines,width,height)
    preferred=[x.id for x in expanded]
    edges=list(dict.fromkeys(edges))
    require(len(edges)<=4*MAX_LINES)
    checked=toposort(lines,edges,preferred)
    byid={x.id:x for x in lines}
    def project(b):
        return [b[0]/width,b[1]/height,b[2]/width,b[3]/height]
    nodes=[{"id":key,"order_index":i,"bbox":project(byid[key].box),
            "text":byid[key].text,"kind":byid[key].kind,
            "words":[{"bbox":project(b),"text":t} for b,t in byid[key].words]}
           for i,key in enumerate(checked)]
    return nodes,[{"from":a,"to":b,"kind":kind} for a,b,kind in edges]


def parse_pdf(data,page,explicit):
    require(type(page) is int and 1<=page<=MAX_PAGES)
    fd=seal(data)
    deadline=time.monotonic()+15
    try:
        info=invoke("pdfinfo",["-f",page,"-l",page,"@input"],fd,deadline).decode("utf-8")
        m=re.search(r"^Pages:\s+(\d+)\s*$",info,re.M)
        require(m and page<=int(m.group(1))<=MAX_PAGES and re.search(r"^Encrypted:\s+no\b",info,re.M))
        rot=re.search(r"^Page(?:\s+\d+)?\s+rot:\s+(\d+)\s*$",info,re.M)
        require(rot is not None)
        if int(rot.group(1))!=0:raise Ambiguous("rotated_page")
        raw=invoke("pdftotext",["-f",page,"-l",page,"-bbox-layout","-cropbox","-enc","UTF-8","@input","-"],fd,deadline)
        method="recursive_xy_cut"
        try:
            width,height,direction,lines=parse_xhtml(raw,explicit)
            nodes,edges=infer_graph(lines,width,height,direction)
        except Ambiguous as first:
            if str(first) not in ("overlapping_line_geometry","ambiguous_row_or_column","overlapping_word_geometry"):
                raise
            try:
                width,height,direction,lines,order,links=recover_global_gutters(raw,explicit)
                nodes,edges=graph_output(lines,order,links,width,height)
                method="global_word_gutter_recovery"
            except Ambiguous:
                raise first
        result={"status":"ordered_geometric","page":page,"page_count":int(m.group(1)),
                "page_size_points":[width,height],"direction":direction,"method":method,"source_sha256":digest(data),
                "nodes":nodes,"edges":edges,"accuracy_measured":False}
        result["graph_sha256"]=digest(canon(result))
        return result
    except Ambiguous as exc:
        return {"status":"needs_review","reason":str(exc),"page":page,"nodes":[],"edges":[],
                "accuracy_measured":False}
    finally:
        os.close(fd)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("pdf")
    parser.add_argument("--page",type=int,default=1)
    parser.add_argument("--direction",choices=("auto","ltr","rtl"),default="auto")
    args=parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    try:
        result=parse_pdf(read_pdf(args.pdf),args.page,args.direction)
        print(canon(result).decode())
        return 0 if result["status"]=="ordered_geometric" else 3
    except (Refused,ValueError,KeyError,OSError,ET.ParseError,subprocess.SubprocessError):
        print("Reading-order parser refused or failed",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
