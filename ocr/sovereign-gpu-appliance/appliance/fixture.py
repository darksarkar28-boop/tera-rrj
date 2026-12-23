"""Generate a deterministic three-page civilian document QA fixture."""
from pathlib import Path
import sys


def pdf_fixture():
    streams = [b"", b"0 0 0 rg 0 0 32 64 re f", b"0 0 0 rg 0 0 64 64 re f"]
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>",
               b"<< /Type /Pages /Kids [3 0 R 5 0 R 7 0 R] /Count 3 >>"]
    for i, content in enumerate(streams):
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 64 64] /Contents {4+2*i} 0 R >>".encode())
        objects.append(f"<< /Length {len(content)} >>\nstream\n".encode()+content+b"\nendstream")
    body=b"%PDF-1.4\n"
    offsets=[0]
    for i, obj in enumerate(objects,1):
        offsets.append(len(body))
        body+=f"{i} 0 obj\n".encode()+obj+b"\nendobj\n"
    xref=len(body)
    body+=f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode()
    body+=b"".join(f"{off:010d} 00000 n \n".encode() for off in offsets[1:])
    return body+f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()


if __name__ == "__main__":
    Path(sys.argv[1]).write_bytes(pdf_fixture())
