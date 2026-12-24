import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CLI = Path(__file__).with_name("probe_pdf.py")


def stream(content, extras=""):
    return (f"<< /Length {len(content)} {extras} >>\nstream\n".encode()
            + content + b"\nendstream")


def pdf(kinds):
    cmap = b"""/CIDInit /ProcSet findresource begin
12 dict begin
begincmap
/CIDSystemInfo << /Registry (Fixture) /Ordering (Mapped) /Supplement 0 >> def
/CMapName /Fixture def
/CMapType 2 def
1 begincodespacerange
<00> <FF>
endcodespacerange
1 beginbfchar
<41> <FFFD>
endbfchar
endcmap
CMapName currentdict /CMap defineresource pop
end
end
"""
    font = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
    objects = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        3: font + b">>",
        4: font + b"/ToUnicode 5 0 R >>",
        5: stream(cmap),
        6: stream(bytes([20, 100, 220, 240]), "/Type /XObject /Subtype /Image /Width 2 /Height 2 /ColorSpace /DeviceGray /BitsPerComponent 8"),
    }
    content = {
        "digital": b"BT /F 20 Tf 40 700 Td (Synthetic contract reference ABC-123) Tj ET",
        "image": b"q 260 0 0 260 30 400 cm /Im Do Q",
        "garbled": b"BT /G 20 Tf 40 700 Td (AAAAAAAAAAAAAAAAAAAAAAAAAAA) Tj ET",
        "sparse": b"BT /F 10 Tf 40 20 Td (Page 1) Tj ET",
    }
    children = []
    for idx, name in enumerate(kinds):
        page_id = 7 + idx * 2
        children.append(f"{page_id} 0 R")
        objects[page_id] = (
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 600 800] "
            "/Resources << /Font << /F 3 0 R /G 4 0 R >> /XObject << /Im 6 0 R >> >> "
            f"/Contents {page_id + 1} 0 R >>"
        ).encode()
        objects[page_id + 1] = stream(content[name])
    objects[2] = f"<< /Type /Pages /Count {len(children)} /Kids [{' '.join(children)}] >>".encode()
    data = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for i, item in sorted(objects.items()):
        offsets.append(len(data))
        data.extend(f"{i} 0 obj\n".encode() + item + b"\nendobj\n")
    xref = len(data)
    data.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        data.extend(f"{offset:010} 00000 n \n".encode())
    data.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return data


class ProbeCLI(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "fixture.pdf"

    def invoke(self):
        return subprocess.run([sys.executable, str(CLI), str(self.path)],
                              capture_output=True, check=False, timeout=10)

    def test_real_mixed_document_preserves_page_order_and_never_emits_text(self):
        self.path.write_bytes(pdf(["digital", "image", "garbled", "sparse"]))
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(b"Synthetic contract", result.stdout)
        rows = json.loads(result.stdout)["pages"]
        self.assertEqual([r["page"] for r in rows], [1, 2, 3, 4])
        self.assertEqual([r["reason"] for r in rows], [
            "readable_text_layer", "no_text_layer", "unreliable_text_mapping", "sparse_text_layer",
        ])
        self.assertEqual([r["route"] for r in rows], ["digital_text_candidate"] + ["ocr_required"] * 3)

    def test_malformed_and_too_many_pages_fail_without_partial_results(self):
        for content in [b"%PDF-1.4\nmalformed marker", pdf(["image"] * 65)]:
            self.path.write_bytes(content)
            result = self.invoke()
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"malformed marker", result.stderr)

    def test_oversized_and_symbolic_link_inputs_are_refused(self):
        with self.path.open("wb") as target:
            target.write(b"%PDF-1.4\n")
            target.truncate(16 * 1024 * 1024 + 1)
        self.assertEqual(self.invoke().returncode, 2)
        self.path.unlink()
        original = self.path.with_name("target.pdf")
        original.write_bytes(pdf(["digital"]))
        self.path.symlink_to(original)
        self.assertEqual(self.invoke().returncode, 2)


if __name__ == "__main__":
    unittest.main()
