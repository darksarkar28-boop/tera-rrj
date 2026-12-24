#!/usr/bin/env python3
"""Bounded local native-document bytes to literal-safe Markdown and measured manifest."""
from __future__ import annotations
import argparse
from dataclasses import dataclass, field
import email
from email import policy
import hashlib
from html.parser import HTMLParser
import io
import json
import posixpath
import re
import resource
import stat
import sys
import tarfile
import time
import unicodedata
import xml.etree.ElementTree as ET
import zipfile

MAX_INPUT = 16 * 1024**2
MAX_TOTAL = 64 * 1024**2
MAX_MEMBER = 8 * 1024**2
MAX_XML = 2 * 1024**2
MAX_OUTPUT = 2 * 1024**2
MAX_ENTRIES = 512
MAX_DEPTH = 4
MAX_RATIO = 50
FORMATS = {"docx","docm","pptx","pptm","xlsx","xlsm","odt","eml","msg","html","htm","zip","tar","txt"}
OFFICE = {"docx","docm","pptx","pptm","xlsx","xlsm","odt"}


class Reject(Exception):
    """Constant messages only; no source bytes or untrusted paths in diagnostics."""


def safe_name(name):
    if not isinstance(name,str) or not name or len(name.encode("utf-8")) > 512:
        raise Reject("invalid entry name")
    if any(ord(c)<32 or ord(c)==127 or unicodedata.category(c) in {"Cf","Cs"} for c in name):
        raise Reject("invalid entry name")
    canonical=unicodedata.normalize("NFKC",name)
    if any(c in canonical for c in ("\\",":","%")) or canonical.startswith("/"):
        raise Reject("unsafe archive path")
    parts=canonical.rstrip("/").split("/")
    if len(parts)>24 or any(p in {"",".",".."} or p.endswith((" ",".")) for p in parts):
        raise Reject("unsafe archive path")
    return canonical.rstrip("/")


def suffix(name):
    return name.rsplit(".",1)[-1].lower() if "." in name else ""


def literal(text):
    # Every untrusted line is inside an indented code block. No Markdown links,
    # HTML, image URLs, formulas, scripts or instructions are interpreted.
    text=text.replace("\r\n","\n").replace("\r","\n")
    safe="".join(c if c in "\n\t" or (not unicodedata.category(c).startswith("C")) else "\ufffd" for c in text)
    return "\n".join("    "+line for line in safe.split("\n"))


@dataclass
class Budget:
    root_size: int
    deadline: float
    entries: int=0
    bytes_read: int=0
    output_bytes: int=0
    max_depth: int=0
    sections: list[str]=field(default_factory=list)
    assets: list[dict]=field(default_factory=list)
    omitted: int=0
    scripts_excluded: int=0
    external_refs_blocked: int=0

    def check(self,depth):
        if depth>MAX_DEPTH or time.monotonic()>self.deadline:
            raise Reject("archive depth or processing deadline exceeded")
        self.max_depth=max(self.max_depth,depth)

    def entry(self,depth):
        self.check(depth)
        self.entries+=1
        if self.entries>MAX_ENTRIES: raise Reject("entry limit exceeded")

    def consumed(self,count):
        self.bytes_read+=count
        if self.bytes_read>MAX_TOTAL or self.bytes_read>self.root_size*MAX_RATIO:
            raise Reject("cumulative expanded bytes or ratio exceeded")
        self.check(self.max_depth)

    def read(self,stream,expected):
        if expected>MAX_MEMBER or expected<0: raise Reject("member size limit exceeded")
        output=bytearray()
        while True:
            chunk=stream.read(64*1024)
            if not chunk: break
            if len(output)+len(chunk)>min(expected,MAX_MEMBER): raise Reject("member exceeded declared length")
            self.consumed(len(chunk))
            output.extend(chunk)
        if len(output)!=expected: raise Reject("member length mismatch")
        return bytes(output)

    def section(self,label,text):
        if not text.strip(): return
        value=f"## Section {len(self.sections)+1}\n\n"+literal(label+"\n"+text)+"\n"
        self.output_bytes+=len(value.encode("utf-8"))
        if self.output_bytes>MAX_OUTPUT: raise Reject("Markdown output limit exceeded")
        self.sections.append(value)

    def asset(self,name,body):
        signatures=((b"\x89PNG\r\n\x1a\n","png"),(b"\xff\xd8\xff","jpeg"),(b"GIF87a","gif"),(b"GIF89a","gif"))
        kind=next((k for prefix,k in signatures if body.startswith(prefix)),None)
        if kind:
            self.assets.append({"name":name,"signature_kind":kind,"bytes":len(body),
                                "sha256":hashlib.sha256(body).hexdigest(),"alt_status":"not_generated",
                                "bytes_exported":False})
        else: self.omitted+=1


def xml(body,budget):
    if len(body)>MAX_XML: raise Reject("XML size exceeded")
    text=body.decode("utf-8-sig",errors="strict")
    if re.search(r"<!\s*(DOCTYPE|ENTITY)",text,re.I) or "\x00" in text:
        raise Reject("XML declarations/entities are not allowed")
    encoding=re.match(r"\s*<\?xml[^?]*encoding\s*=\s*['\"]([^'\"]+)",text,re.I)
    if encoding and encoding[1].lower() not in ("utf-8","utf8","us-ascii"):
        raise Reject("unsupported XML encoding")
    parser=ET.XMLPullParser(events=("start","end"))
    depth=nodes=0
    root=None
    for i in range(0,len(text),16384):
        budget.check(budget.max_depth)
        parser.feed(text[i:i+16384])
        for event,node in parser.read_events():
            if event=="start":
                if root is None: root=node
                depth+=1; nodes+=1
                if depth>64 or nodes>100_000: raise Reject("XML node or depth limit exceeded")
            else: depth-=1
    parser.close()
    if root is None or depth!=0: raise Reject("invalid XML")
    return root


def lname(node): return node.tag.rsplit("}",1)[-1]
def direct(node,tag): return [n for n in node if lname(n)==tag]
def descendants(node,tag): return [n for n in node.iter() if lname(n)==tag]
def text_nodes(node): return "".join(n.text or "" for n in descendants(node,"t"))


def zip_members(body,budget,depth):
    if not body.startswith((b"PK\x03\x04",b"PK\x05\x06")): raise Reject("ZIP signature mismatch")
    out={}; seen=set(); paths={}
    with zipfile.ZipFile(io.BytesIO(body)) as arc:
        if len(arc.infolist())>MAX_ENTRIES: raise Reject("entry limit exceeded")
        for item in arc.infolist():
            budget.entry(depth)
            name=safe_name(item.orig_filename)
            key=name.casefold()
            if key in seen: raise Reject("duplicate or aliased archive entry")
            seen.add(key)
            for end in range(1,len(key.split("/"))):
                prefix="/".join(key.split("/")[:end])
                if paths.get(prefix)=="file": raise Reject("file/directory collision")
            if not item.is_dir() and any(k.startswith(key+"/") for k in paths):
                raise Reject("file/directory collision")
            paths[key]="dir" if item.is_dir() else "file"
            mode=(item.external_attr>>16)&0xffff
            kind=stat.S_IFMT(mode)
            if kind not in (0,stat.S_IFREG,stat.S_IFDIR) or (kind==stat.S_IFDIR and not item.is_dir()):
                raise Reject("archive links/devices are forbidden")
            if item.flag_bits&1 or item.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):
                raise Reject("encrypted or unsupported compression")
            if item.is_dir():
                if item.file_size: raise Reject("invalid directory member")
                continue
            if item.file_size > MAX_MEMBER or item.file_size > max(1,item.compress_size)*MAX_RATIO:
                raise Reject("member expansion ratio exceeded")
            with arc.open(item) as stream:
                out[name]=budget.read(stream,item.file_size)
    return out


def relationships(members,owner,budget):
    relpath=posixpath.join(posixpath.dirname(owner),"_rels",posixpath.basename(owner)+".rels")
    if relpath not in members:return {}
    root=xml(members[relpath],budget)
    if root.tag!="{http://schemas.openxmlformats.org/package/2006/relationships}Relationships":
        raise Reject("invalid OOXML relationships")
    links={}
    for node in root:
        if lname(node)!="Relationship":continue
        ident=node.get("Id",""); target=node.get("Target",""); mode=node.get("TargetMode","Internal")
        if not ident or ident in links:raise Reject("duplicate relationship")
        if mode.lower()!="internal": links[ident]=None; budget.external_refs_blocked+=1;continue
        if not target or any(c in target for c in ("\\",":","%","?","#")) or target.startswith("//"):
            links[ident]=None; budget.external_refs_blocked+=1;continue
        # OPC targets beginning with one slash refer to package root, never
        # host filesystem. Reject dot-dot above that root before normalization.
        path=posixpath.normpath(target[1:] if target.startswith("/") else posixpath.join(posixpath.dirname(owner),target))
        if path.startswith("../") or path=="..":raise Reject("relationship escapes package")
        links[ident]=safe_name(path)
    return links


REL_ID="{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
W="{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
P="{http://schemas.openxmlformats.org/presentationml/2006/main}"
S="{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def office(members,kind,name,budget):
    # Never execute or export macro/project, embedded binary, external link, OLE or ActiveX contents.
    if kind=="odt":
        if members.get("mimetype")!=b"application/vnd.oasis.opendocument.text" or "content.xml" not in members:
            raise Reject("ODT signature mismatch")
        root=xml(members["content.xml"],budget)
        paragraphs=["".join(n.itertext()) for n in root.iter() if lname(n) in ("p","h")]
        budget.section(name,"\n".join(paragraphs))
        for path,body in members.items():
            if path.startswith(("Scripts/","Basic/")): budget.scripts_excluded+=1
            elif path.startswith("Pictures/"): budget.asset(name+"/"+path,body)
        return
    main={"docx":"word/document.xml","docm":"word/document.xml","pptx":"ppt/presentation.xml",
          "pptm":"ppt/presentation.xml","xlsx":"xl/workbook.xml","xlsm":"xl/workbook.xml"}[kind]
    if "[Content_Types].xml" not in members or main not in members:
        raise Reject("OOXML package signature mismatch")
    manifest=xml(members["[Content_Types].xml"],budget)
    if manifest.tag!="{http://schemas.openxmlformats.org/package/2006/content-types}Types":
        raise Reject("invalid OOXML content types")
    targets=[n.get("ContentType","") for n in manifest if n.get("PartName")=="/"+main]
    if len(targets)!=1 or not any(x in targets[0].lower() for x in
            ("wordprocessingml","presentationml","spreadsheetml","ms-word","ms-powerpoint","ms-excel")):
        raise Reject("OOXML main type mismatch")
    for path,body in members.items():
        lower=path.lower()
        if any(t in lower for t in ("vbaproject","vbasignature","/activex/","/embeddings/")):
            budget.scripts_excluded+=1
        elif "/media/" in lower:
            budget.asset(name+"/"+path,body)
    root=xml(members[main],budget)
    links=relationships(members,main,budget)
    # Validate every relationship part as inert package XML, including references
    # from slides and worksheets. Only the main slide/sheet relationships are followed.
    main_rel=posixpath.join(posixpath.dirname(main),"_rels",posixpath.basename(main)+".rels")
    for relpath in members:
        if relpath.endswith(".rels") and relpath!=main_rel:
            if relpath=="_rels/.rels":
                owner=""
            elif "/_rels/" in relpath:
                parent,tail=relpath.rsplit("/_rels/",1)
                if "/" in tail:raise Reject("invalid relationship part path")
                owner=posixpath.join(parent,tail[:-5])
            else:raise Reject("invalid relationship part path")
            relationships(members,owner,budget)
    if kind.startswith("doc"):
        if root.tag!=W+"document": raise Reject("DOCX main XML mismatch")
        body_nodes=direct(root,"body")
        if len(body_nodes)!=1: raise Reject("missing document body")
        lines=[]
        for node in body_nodes[0]:
            if lname(node)=="p": lines.append(text_nodes(node))
            elif lname(node)=="tbl":
                for row in direct(node,"tr"):
                    lines.append(" | ".join(text_nodes(cell) for cell in direct(row,"tc")))
        budget.section(name,"\n".join(lines))
    elif kind.startswith("ppt"):
        if root.tag!=P+"presentation": raise Reject("PPTX main XML mismatch")
        slide_ids=descendants(root,"sldId")
        if not slide_ids:raise Reject("no slides")
        for i,node in enumerate(slide_ids,1):
            path=links.get(node.get(REL_ID))
            if path is None or not path.startswith("ppt/slides/") or path not in members:
                raise Reject("slide target missing or unsafe")
            slide=xml(members[path],budget)
            if slide.tag!=P+"sld":raise Reject("invalid slide XML")
            lines=[text_nodes(p) for p in descendants(slide,"p")]
            budget.section(f"{name} / slide {i}","\n".join(lines))
    else:
        if root.tag!=S+"workbook":raise Reject("XLSX main XML mismatch")
        shared=[]
        if "xl/sharedStrings.xml" in members:
            shared=[text_nodes(n) for n in descendants(xml(members["xl/sharedStrings.xml"],budget),"si")]
        sheets=descendants(root,"sheet")
        if not sheets:raise Reject("no worksheets")
        for sheet in sheets:
            path=links.get(sheet.get(REL_ID))
            if path is None or not path.startswith("xl/worksheets/") or path not in members:
                raise Reject("worksheet target missing or unsafe")
            ws=xml(members[path],budget)
            if ws.tag!=S+"worksheet":raise Reject("invalid sheet XML")
            lines=[]
            for row in descendants(ws,"row"):
                cells=[]
                for cell in direct(row,"c"):
                    ref=cell.get("r","")
                    if not re.fullmatch(r"[A-Z]{1,3}[1-9][0-9]{0,6}",ref):raise Reject("invalid cell reference")
                    vals=direct(cell,"v")
                    value=vals[0].text or "" if vals else ""
                    if cell.get("t")=="s":
                        if not re.fullmatch(r"[0-9]{1,8}",value) or int(value)>=len(shared):raise Reject("invalid shared string index")
                        value=shared[int(value)]
                    elif cell.get("t")=="inlineStr": value=text_nodes(cell)
                    formula=direct(cell,"f")
                    if formula:value="formula (not evaluated): "+(formula[0].text or "")+" ; cached: "+value
                    cells.append(ref+": "+value)
                lines.append(" | ".join(cells))
            budget.section(name+" / sheet "+sheet.get("name","unnamed"),"\n".join(lines))


class SafeHtml(HTMLParser):
    BLOCK={"script","style","iframe","object","embed","svg","math","template","noscript","head"}
    BREAK={"p","div","li","br","tr","td","th","h1","h2","h3","h4","section","article"}
    def __init__(self,budget):super().__init__(convert_charrefs=True);self.budget=budget;self.block=[];self.parts=[]
    def handle_starttag(self,tag,attrs):
        if self.block:
            if tag in self.BLOCK:self.block.append(tag)
            return
        if tag in self.BLOCK:
            self.block.append(tag);self.budget.scripts_excluded+=1;return
        if tag in self.BREAK:self.parts.append("\n")
        if tag in {"a","img","link","form","video","audio","source"} and any(k in {"href","src","action","srcset"} for k,_ in attrs):
            self.budget.external_refs_blocked+=1
    def handle_endtag(self,tag):
        if self.block:
            if tag==self.block[-1]:self.block.pop()
        elif tag in self.BREAK:self.parts.append("\n")
    def handle_data(self,data):
        if not self.block:self.parts.append(data)


def html(body,budget):
    text=body.decode("utf-8-sig","strict")
    if not re.search(r"<(?:!doctype\s+html|html(?:\s|>)|body(?:\s|>)|p(?:\s|>)|div(?:\s|>)|section(?:\s|>)|h[1-6](?:\s|>))",text,re.I):
        raise Reject("HTML markup signature missing")
    p=SafeHtml(budget);p.feed(text);p.close();return "".join(p.parts)


def eml(body,name,budget,depth):
    if b"\n\n" not in body and b"\r\n\r\n" not in body:raise Reject("message header/body missing")
    msg=email.message_from_bytes(body,policy=policy.default)
    if not any(key in msg for key in ("From","Subject","MIME-Version","Content-Type","To","Date")) or msg.defects:raise Reject("malformed email")
    budget.section(name,"Subject: "+str(msg.get("Subject","")))
    def walk(part,level,omit_body=False):
        budget.entry(level)
        if part.defects:raise Reject("malformed MIME")
        if part.is_multipart():
            children=list(part.iter_parts())
            if part.get_content_type()=="multipart/alternative":
                preferred=next((x for x in children if x.get_content_type()=="text/plain"),children[0] if children else None)
                for x in children:walk(x,level+1,omit_body or x is not preferred)
            else:
                for x in children:walk(x,level+1,omit_body)
            return
        cte=str(part.get("Content-Transfer-Encoding","7bit")).lower()
        if cte not in {"7bit","8bit","binary","base64","quoted-printable"}:raise Reject("unsupported MIME encoding")
        data=part.get_payload(decode=True)
        if part.defects or not isinstance(data,bytes) or len(data)>MAX_MEMBER:raise Reject("invalid MIME body")
        budget.consumed(len(data))
        filename=part.get_filename()
        if filename:
            path=safe_name(filename)
            dispatch_member(data,name+"/"+path,budget,level+1)
        elif not omit_body:
            typ=part.get_content_type()
            if typ=="text/plain":
                charset=part.get_content_charset() or "utf-8"
                if charset.lower() not in {"utf-8","us-ascii","ascii","iso-8859-1","windows-1252"}:raise Reject("unsupported MIME charset")
                budget.section(name,data.decode(charset,"strict"))
            elif typ=="text/html":budget.section(name,html(data,budget))
            else:budget.omitted+=1
    walk(msg,depth)


def msg(body,name,budget,depth):
    if not body.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):raise Reject("MSG OLE signature mismatch")
    try:import olefile
    except ImportError:raise Reject("MSG parser not installed") from None
    with olefile.OleFileIO(io.BytesIO(body),raise_defects=olefile.DEFECT_INCORRECT) as ole:
        names=ole.listdir(streams=True,storages=False)
        if len(names)>MAX_ENTRIES:raise Reject("MSG stream limit exceeded")
        content={}
        for parts in names:
            budget.entry(depth)
            path="/".join(parts)
            safe_name(path)
            size=ole.get_size(parts)
            if not 0<=size<=MAX_MEMBER or budget.bytes_read+size>MAX_TOTAL:raise Reject("MSG stream size exceeded")
            with ole.openstream(parts) as stream:
                content[path]=budget.read(stream,size)
        if ole.parsing_issues:raise Reject("malformed MSG compound file")
        def prop(prefix,tag):
            for encoding,sub in (("utf-16-le","001F"),("cp1252","001E")):
                key=prefix+"__substg1.0_"+tag+sub
                if key in content:return content[key].decode(encoding,"strict").rstrip("\x00")
            return None
        text=prop("","1000")
        subject=prop("","0037") or ""
        if text is None:raise Reject("MSG plain body not present")
        budget.section(name,"Subject: "+subject+"\n"+text)
        for path,data in content.items():
            if path.startswith("__attach_version1.0_") and path.endswith("/__substg1.0_37010102"):
                prefix=path.rsplit("/",1)[0]+"/"
                filename=prop(prefix,"3707") or prop(prefix,"3704")
                if filename:dispatch_member(data,name+"/"+safe_name(filename),budget,depth+1)
                else:budget.omitted+=1


def dispatch_member(body,name,budget,depth):
    kind=suffix(name)
    if kind in FORMATS:unpack(body,name,kind,budget,depth)
    elif kind in {"png","jpg","jpeg","gif"}:budget.asset(name,body)
    else:budget.omitted+=1


def unpack(body,name,kind,budget,depth):
    budget.check(depth)
    if kind=="zip" or kind in OFFICE:
        members=zip_members(body,budget,depth)
        if kind in OFFICE:office(members,kind,name,budget)
        else:
            for path,data in members.items():dispatch_member(data,name+"/"+path,budget,depth+1)
    elif kind=="tar":
        seen=set(); files=set()
        with tarfile.open(fileobj=io.BytesIO(body),mode="r|") as arc:
            for item in arc:
                budget.entry(depth)
                path=safe_name(item.name)
                if path.casefold() in seen:raise Reject("duplicate TAR name")
                seen.add(path.casefold())
                key=path.casefold()
                if any("/".join(key.split("/")[:i]) in files for i in range(1,len(key.split("/")))):
                    raise Reject("TAR file/directory collision")
                if item.isdir():continue
                if any(old.startswith(key+"/") for old in seen):raise Reject("TAR file/directory collision")
                files.add(key)
                if not item.isfile() or item.issparse():raise Reject("TAR links/devices/sparse forbidden")
                with arc.extractfile(item) as stream:
                    data=budget.read(stream,item.size)
                dispatch_member(data,name+"/"+path,budget,depth+1)
    elif kind=="eml":eml(body,name,budget,depth)
    elif kind=="msg":msg(body,name,budget,depth)
    elif kind in {"html","htm"}:budget.section(name,html(body,budget))
    elif kind=="txt":budget.section(name,body.decode("utf-8-sig","strict"))
    else:raise Reject("unsupported native format")


def convert(body,name):
    started=time.monotonic()
    name=safe_name(name)
    if "/" in name or not body or len(body)>MAX_INPUT:raise Reject("invalid input")
    kind=suffix(name)
    if kind not in FORMATS:raise Reject("unsupported native format")
    budget=Budget(len(body),started+15)
    unpack(body,name,kind,budget,0)
    markdown="# Native document\n\n"+"\n".join(budget.sections)
    if len(markdown.encode())>MAX_OUTPUT:raise Reject("Markdown output limit exceeded")
    return {"format":kind,"markdown":markdown,"source_sha256":hashlib.sha256(body).hexdigest(),
            "input_bytes":len(body),"expanded_bytes_read":budget.bytes_read,"entries_seen":budget.entries,
            "max_depth":budget.max_depth,"assets":budget.assets,"unsupported_entries_omitted":budget.omitted,
            "active_content_excluded":budget.scripts_excluded,"external_refs_blocked":budget.external_refs_blocked,
            "r38_alt_dispatched":False,"authenticated_ingestion":False,
            "elapsed_ms":round((time.monotonic()-started)*1000,3)}


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--name",required=True)
    args=parser.parse_args()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(512*1024**2,)*2)
    resource.setrlimit(resource.RLIMIT_CPU,(15,16))
    try:
        result=convert(sys.stdin.buffer.read(MAX_INPUT+1),args.name)
        payload=json.dumps(result,ensure_ascii=True,allow_nan=False)
        if len(payload)>MAX_OUTPUT*6:raise Reject("serialized output exceeded limit")
    except Exception:
        # CLI boundary must never echo a malformed document or partial output.
        # Library callers retain the typed exception for isolated synthetic tests.
        print("native document rejected or exceeds policy limits",file=sys.stderr)
        return 2
    print(payload)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
