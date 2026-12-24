import email.message
import io
import hashlib
import time
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import unittest
import warnings
import zipfile

import native_unpack as n

HERE=Path(__file__).resolve().parent
CT="http://schemas.openxmlformats.org/package/2006/content-types"
W="http://schemas.openxmlformats.org/wordprocessingml/2006/main"
P="http://schemas.openxmlformats.org/presentationml/2006/main"
S="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
R="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG="http://schemas.openxmlformats.org/package/2006/relationships"


def package(members, compression=zipfile.ZIP_DEFLATED):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",compression=compression) as arc:
        for path,data in members:
            arc.writestr(path,data)
    return out.getvalue()


def manifest(main,kind):
    return f'<Types xmlns="{CT}"><Override PartName="/{main}" ContentType="application/vnd.openxmlformats-officedocument.{kind}+xml"/></Types>'


def docx(extra=(),xml=None):
    body=f'<w:document xmlns:w="{W}"><w:body><w:p><w:r><w:t>Native document alpha</w:t></w:r></w:p><w:tbl><w:tr><w:tc><w:p><w:r><w:t>Row one</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Cell two</w:t></w:r></w:p></w:tc></w:tr></w:tbl></w:body></w:document>'
    return package([("[Content_Types].xml",manifest("word/document.xml","wordprocessingml.document.main")),
                    ("word/document.xml",body if xml is None else xml),*extra])


def rels(items):
    return '<Relationships xmlns="'+PKG+'">'+''.join(f'<Relationship Id="{i}" Target="{t}" Type="fixture"/>' for i,t in items)+'</Relationships>'


def pptx():
    return package([("[Content_Types].xml",manifest("ppt/presentation.xml","presentationml.presentation.main")),
                    ("ppt/presentation.xml",f'<p:presentation xmlns:p="{P}" xmlns:r="{R}"><p:sldIdLst><p:sldId r:id="r2"/><p:sldId r:id="r1"/></p:sldIdLst></p:presentation>'),
                    ("ppt/_rels/presentation.xml.rels",rels([("r1","slides/slide1.xml"),("r2","slides/slide2.xml")])),
                    ("ppt/slides/slide1.xml",f'<p:sld xmlns:p="{P}" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:p><a:r><a:t>Second in manifest</a:t></a:r></a:p></p:sld>'),
                    ("ppt/slides/slide2.xml",f'<p:sld xmlns:p="{P}" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"><a:p><a:r><a:t>First in manifest</a:t></a:r></a:p></p:sld>')])


def xlsx():
    return package([("[Content_Types].xml",manifest("xl/workbook.xml","spreadsheetml.sheet.main")),
                    ("xl/workbook.xml",f'<workbook xmlns="{S}" xmlns:r="{R}"><sheets><sheet name="Ledger" r:id="r1"/></sheets></workbook>'),
                    ("xl/_rels/workbook.xml.rels",rels([("r1","/xl/worksheets/sheet1.xml")])),
                    ("xl/sharedStrings.xml",f'<sst xmlns="{S}"><si><r><t>Unicode </t></r><r><t>बजट</t></r></si></sst>'),
                    ("xl/worksheets/sheet1.xml",f'<worksheet xmlns="{S}"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>Inline</t></is></c><c r="D1"><f>HYPERLINK("https://example.invalid")</f><v>7</v></c></row></sheetData></worksheet>')])


def tar(entries):
    out=io.BytesIO()
    with tarfile.open(fileobj=out,mode="w") as arc:
        for name,body in entries:
            item=tarfile.TarInfo(name);item.size=len(body)
            arc.addfile(item,io.BytesIO(body))
    return out.getvalue()


def msg_fixture():
    # Minimal synthetic CFB container using a regular 4096-byte stream.
    # No real email or identifying metadata. This uses the MSG Unicode body property.
    free=0xffffffff;end=0xfffffffe;fat=0xfffffffd
    header=bytearray(512)
    header[:8]=bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<HHHHH",header,24,0x3e,3,0xfffe,9,6)
    struct.pack_into("<IIIIIIIII",header,40,0,1,0,0,4096,end,0,end,0)
    struct.pack_into("<109I",header,76,9,*([free]*108))
    def entry(name,kind,child,start,size):
        data=bytearray(128); encoded=(name+"\x00").encode("utf-16-le")
        data[:len(encoded)]=encoded
        struct.pack_into("<HBBIII",data,64,len(encoded),kind,1,free,free,child)
        struct.pack_into("<IQ",data,116,start,size)
        return bytes(data)
    directory=entry("Root Entry",5,1,end,0)+entry("__substg1.0_1000001F",2,free,1,4096)+bytes(256)
    content="Synthetic MSG Unicode body only".encode("utf-16-le").ljust(4096,b"\0")
    fat_sector=struct.pack("<128I",end,2,3,4,5,6,7,8,end,fat,*([free]*118))
    return bytes(header)+directory+content+fat_sector


def invoke(body,name):
    result=subprocess.run([sys.executable,str(HERE/"native_unpack.py"),"--name",name],input=body,capture_output=True)
    if result.returncode:raise AssertionError(result.stderr.decode())
    return json.loads(result.stdout)


class NativeTests(unittest.TestCase):
    def test_actual_docx_tables_macro_and_external_relationship(self):
        data=docx([("word/vbaProject.bin",b"synthetic inert macro bytes"),
                   ("word/media/sample.png",b"\x89PNG\r\n\x1a\n"+b"synthetic logo bytes"),
                   ("word/_rels/document.xml.rels",f'<Relationships xmlns="{PKG}"><Relationship Id="x" Target="https://example.invalid" TargetMode="External"/></Relationships>')])
        out=invoke(data,"report.docx")
        self.assertIn("Native document alpha",out["markdown"])
        self.assertIn("Row one | Cell two",out["markdown"])
        self.assertNotIn("synthetic inert macro",out["markdown"])
        self.assertNotIn("https://example.invalid",out["markdown"])
        self.assertEqual(out["active_content_excluded"],1)
        self.assertEqual(out["external_refs_blocked"],1)
        self.assertEqual(out["assets"][0]["alt_status"],"not_generated")
        self.assertFalse(out["assets"][0]["bytes_exported"])
        self.assertFalse(out["r38_alt_dispatched"])
        self.assertGreater(out["expanded_bytes_read"],0)
        print(f"actual native DOCX conversion {out['elapsed_ms']:.3f}ms; {out['entries_seen']} archive entries")

    def test_native_large_docx_fixture_timing(self):
        texts=[f"Paragraph {i}: synthetic {hashlib.sha256(str(i).encode()).hexdigest()}" for i in range(1000)]
        xml=f'<w:document xmlns:w="{W}"><w:body>'+''.join(f'<w:p><w:r><w:t>{t}</w:t></w:r></w:p>' for t in texts)+'</w:body></w:document>'
        payload=docx(xml=xml)
        started=time.monotonic()
        out=invoke(payload,"large.docx")
        elapsed=(time.monotonic()-started)*1000
        self.assertEqual(sum(1 for line in out["markdown"].splitlines() if line.startswith("    Paragraph ")),1000)
        for text in texts:self.assertIn(text,out["markdown"])
        print(f"1,000-paragraph synthetic native DOCX: {out['elapsed_ms']:.3f}ms parser, {elapsed:.3f}ms fresh-process CLI (not representative SLA)")

    def test_actual_pptx_and_xlsx(self):
        out=invoke(pptx(),"deck.pptx")
        self.assertLess(out["markdown"].index("First in manifest"),out["markdown"].index("Second in manifest"))
        out=invoke(xlsx(),"book.xlsx")
        self.assertIn("A1: Unicode बजट",out["markdown"])
        self.assertIn("C1: Inline",out["markdown"])
        self.assertIn("D1: formula (not evaluated):",out["markdown"])
        self.assertTrue(all(line.startswith("    ") or not line or line.startswith("#") for line in out["markdown"].splitlines()))

    def test_actual_nested_zip_tar_eml_and_html(self):
        message=email.message.EmailMessage()
        message["Subject"]="Synthetic message"
        message.set_content("Plain body [literal](https://example.invalid)")
        message.add_alternative("<html><body>preferred plain alternative</body></html>",subtype="html")
        message.add_attachment(docx(),maintype="application",subtype="octet-stream",filename="report.docx")
        html=b"<html><body><script>BAD_SCRIPT</script><p>Visible text</p><img src='https://example.invalid/x'></body></html>"
        data=package([("mail.eml",message.as_bytes()),("docs.tar",tar([("site.html",html)]))],zipfile.ZIP_STORED)
        out=invoke(data,"archive.zip")
        for text in ("Plain body","Native document alpha","Visible text"):self.assertIn(text,out["markdown"])
        for text in ("BAD_SCRIPT","preferred plain alternative","https://example.invalid/x"):self.assertNotIn(text,out["markdown"])
        self.assertIn("    Plain body [literal](https://example.invalid)",out["markdown"])
        self.assertGreaterEqual(out["max_depth"],3)
        self.assertFalse(out["authenticated_ingestion"])

    def test_actual_msg_and_odt(self):
        out=invoke(msg_fixture(),"note.msg")
        self.assertIn("Synthetic MSG Unicode body only",out["markdown"])
        odt=package([("mimetype",b"application/vnd.oasis.opendocument.text"),
                    ("content.xml",'<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><text:p>ODT text</text:p></office:body></office:document-content>')])
        self.assertIn("ODT text",invoke(odt,"note.odt")["markdown"])

    def assert_rejected(self,data,name="archive.zip"):
        p=subprocess.run([sys.executable,str(HERE/"native_unpack.py"),"--name",name],input=data,capture_output=True)
        self.assertEqual(p.returncode,2,p.stderr)
        self.assertEqual(p.stdout,b"")

    def test_symlinks_traversal_duplicate_bomb_depth_rejected(self):
        for path in ("../outside.txt","/absolute.txt","C:\\abs.txt","a/../b.txt","a/%2e%2e/b.txt"):
            self.assert_rejected(package([(path,b"data")]))
        self.assert_rejected(package([("same.txt",b"a"),("SAME.txt",b"b")]))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            self.assert_rejected(package([("same.txt",b"a"),("same.txt",b"b")]))
        link=zipfile.ZipInfo("link");link.create_system=3;link.external_attr=(stat.S_IFLNK|0o777)<<16
        self.assert_rejected(package([(link,b"outside")]))
        self.assert_rejected(package([("large.txt",b"x"*500_000)]))
        nested=package([("a.txt",b"abc")],zipfile.ZIP_STORED)
        for _ in range(5):nested=package([("nested.zip",nested)],zipfile.ZIP_STORED)
        self.assert_rejected(nested)

    def test_entry_limit_crc_encryption_and_internal_relationship_rejected(self):
        small=package([(f"{i}.txt",b"x") for i in range(513)],zipfile.ZIP_STORED)
        self.assert_rejected(small)
        corrupt=bytearray(package([("data.txt",b"abcdef")],zipfile.ZIP_STORED))
        pos=corrupt.index(b"abcdef")
        corrupt[pos]=0
        self.assert_rejected(bytes(corrupt))
        encrypted=bytearray(package([("data.txt",b"abcdef")],zipfile.ZIP_STORED))
        local=encrypted.index(b"PK\x03\x04"); central=encrypted.index(b"PK\x01\x02")
        for at in [local+6,central+8]:encrypted[at]|=1
        self.assert_rejected(bytes(encrypted))
        self.assert_rejected(docx([("word/_rels/document.xml.rels",rels([("a","../../outside.xml")]))]),"x.docx")
        nested="<x>"*70+"</x>"*70
        self.assert_rejected(docx(xml=nested),"deep.docx")

    def test_malformed_xml_traversal_and_unsupported_formats(self):
        self.assert_rejected(docx(xml='<!DOCTYPE x [<!ENTITY ext SYSTEM "file:///discarded">]><x>&ext;</x>'),"unsafe.docx")
        self.assert_rejected(docx(xml="<bad>"),"bad.docx")
        self.assert_rejected(b"not zip","x.docx")
        self.assert_rejected(b"abc","x.rtf")
        self.assert_rejected(b"not MSG","x.msg")
        data=io.BytesIO()
        with tarfile.open(fileobj=data,mode="w") as arc:
            item=tarfile.TarInfo("link");item.type=tarfile.SYMTYPE;item.linkname="outside";arc.addfile(item)
        self.assert_rejected(data.getvalue(),"x.tar")


if __name__=="__main__":unittest.main()
