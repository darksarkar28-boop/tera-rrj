"""Synthetic PDF with text, raster-only page and blank pages. No real document data."""
import os
from pathlib import Path
import re
import sys
import time
import zlib

from observer import invoke,sealed

CANARY="PRIVATE CANARY 48392"


def pdf(pages):
    objects=[b"<< /Type /Catalog /Pages 2 0 R >>",b"",
             b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    refs=[]
    for text,raster in pages:
        page_id=len(objects)+1
        refs.append(page_id)
        content_id=page_id+1
        if raster is None:
            resources=b"<< /Font << /F1 3 0 R >> >>"
            content=b"BT /F1 28 Tf 30 160 Td ("+text.encode()+b") Tj ET" if text else b""
        else:
            w,h,data=raster
            image_id=page_id+2
            resources=f"<< /XObject << /Im {image_id} 0 R >> >>".encode()
            content=b"q 400 0 0 200 0 0 cm /Im Do Q"
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 400 200] /Contents {content_id} 0 R /Resources ".encode()+resources+b" >>")
        objects.append(f"<< /Length {len(content)} >>\nstream\n".encode()+content+b"\nendstream")
        if raster is not None:
            compressed=zlib.compress(data)
            objects.append(f"<< /Type /XObject /Subtype /Image /Width {w} /Height {h} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length {len(compressed)} >>\nstream\n".encode()+compressed+b"\nendstream")
    objects[1]=b"<< /Type /Pages /Kids ["+b" ".join(f"{r} 0 R".encode() for r in refs)+f"] /Count {len(refs)} >>".encode()
    out=b"%PDF-1.4\n";offsets=[0]
    for i,obj in enumerate(objects,1):
        offsets.append(len(out));out+=f"{i} 0 obj\n".encode()+obj+b"\nendobj\n"
    xref=len(out)
    out+=f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode()
    out+=b"".join(f"{x:010d} 00000 n \n".encode() for x in offsets[1:])
    return out+f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()


def make():
    fd=sealed(pdf([(CANARY,None)]))
    try:
        raster=invoke("pdftoppm",["-f",1,"-l",1,"-singlefile","-scale-to",1200,"-gray","@input"],fd,time.monotonic()+5)
    finally:
        os.close(fd)
    header=re.match(rb"P5\s+(\d+)\s+(\d+)\s+255\n",raster)
    if not header:
        raise RuntimeError("fixture raster invalid")
    w,h=map(int,header.groups())
    data=raster[header.end():]
    assert len(data)==w*h
    return pdf([(CANARY,None),("",(w,h,data)),("ordinary document",None),("another page",None),("",None)])


if __name__=="__main__":
    Path(sys.argv[1]).write_bytes(make())
