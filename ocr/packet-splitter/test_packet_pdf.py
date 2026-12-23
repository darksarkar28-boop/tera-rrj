import io
import json
import subprocess
import sys
import unittest
import zlib
from pathlib import Path

import packet_pdf as packet

HERE = Path(__file__).resolve().parent


def pdf(pages, *, images=False):
    """Independent synthetic PDF writer, using simple Helvetica or raster images."""
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"", b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    kids = []

    def put(obj):
        objects.append(obj)
        return len(objects)

    def stream(data, extra=b""):
        return b"<< /Length " + str(len(data)).encode() + b" " + extra + b" >>\nstream\n" + data + b"\nendstream"

    for page in pages:
        if images:
            width, height, pixels = page
            img = put(stream(zlib.compress(pixels),
                             f"/Type /XObject /Subtype /Image /Width {width} /Height {height} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode".encode()))
            res = f"/XObject << /Im0 {img} 0 R >>"
            content = b"q 612 0 0 792 0 0 cm /Im0 Do Q"
        else:
            res = "/Font << /F1 3 0 R >>"
            content = b"BT /F1 26 Tf 65 710 Td " + b" ".join(
                b"(" + line.encode("ascii") + b") Tj 0 -55 Td" for line in page) + b" ET"
        content_id = put(stream(content))
        kids.append(put(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << {res} >> /Contents {content_id} 0 R >>".encode()))
    objects[1] = f"<< /Type /Pages /Count {len(kids)} /Kids [{' '.join(f'{k} 0 R' for k in kids)}] >>".encode()
    out = b"%PDF-1.4\n"
    offsets = [0]
    for i, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + obj + b"\nendobj\n"
    start = len(out)
    out += f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode()
    out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets[1:])
    return out + f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode()


def image_only(pages):
    rendered = []
    for page in pages:
        raw = subprocess.check_output(["/usr/bin/pdftoppm", "-singlefile", "-scale-to", "1400", "-gray", "-"],
                                      input=pdf([page]), stderr=subprocess.DEVNULL)
        _, dims, _, pixels = raw.split(b"\n", 3)
        w, h = map(int, dims.split())
        rendered.append((w, h, pixels))
    return pdf(rendered, images=True)


def boundary_f1(result, truth):
    predicted = {r["start_page"] for r in result["split_indices"] if r["start_page"] != 1}
    return 2 * len(predicted & truth) / (len(predicted) + len(truth)) if predicted or truth else 1.0


class PacketTests(unittest.TestCase):
    def test_real_scanned_packet_and_independent_boundary_truth(self):
        # Actual image-only PDF; same-type consecutive documents, one-page exhibit,
        # then a different multi-page document. Truth is fixed independently.
        pages = [
            ["BANK STATEMENT", "Page 1 of 2", "SYNTHETIC PRIVATE CONTENT"],
            ["BANK STATEMENT", "Page 2 of 2", "SYNTHETIC PRIVATE CONTENT"],
            ["BANK STATEMENT", "Page 1 of 1", "SYNTHETIC PRIVATE CONTENT"],
            ["EXHIBIT A", "Page 1 of 1"],
            ["LAB REPORT", "Page 1 of 2"],
            ["LAB REPORT", "Page 2 of 2"],
        ]
        body = image_only(pages)
        process = subprocess.run([sys.executable, str(HERE / "packet_pdf.py")],
                                 input=body, capture_output=True, check=True)
        report = json.loads(process.stdout)
        import hashlib
        self.assertEqual(report["source_sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(report["page_count"], 6)
        self.assertEqual([(r["start_page"], r["end_page"], r["doc_type_tag"]) for r in report["split_indices"]],
                         [(1, 2, "bank_statement"), (3, 3, "bank_statement"), (4, 4, "exhibit"), (5, 6, "lab_report")])
        self.assertEqual(boundary_f1(report, {3, 4, 5}), 1.0)
        self.assertTrue(report["sequence_consistent"])
        self.assertFalse(report["automatic_split_authorized"])
        self.assertNotIn("PRIVATE", json.dumps(report))
        print("scanned fixture: 6 pages, 3 independently labeled boundaries, F1=1.0")

    def test_actual_ocr_closed_document_taxonomy(self):
        templates = [
            ("MORTGAGE NOTE", "mortgage_note"), ("WAGE AND TAX STATEMENT", "w2_tax"),
            ("BANK STATEMENT", "bank_statement"), ("MEDICAL CLAIM", "medical_claim"),
            ("LAB REPORT", "lab_report"), ("IDENTITY CARD", "id_card"),
            ("EXHIBIT B", "exhibit"), ("CLOSING DISCLOSURE", "closing_disclosure"),
            ("EXPLANATION OF BENEFITS", "insurance_eob"), ("PAY STUB", "paystub"),
            ("TITLE DEED", "title_deed"), ("POWER OF ATTORNEY", "power_of_attorney"),
        ]
        report = packet.classify_pdf(io.BytesIO(pdf([[title, "Page 1 of 1"] for title, _ in templates])))
        self.assertEqual([row["doc_type_tag"] for row in report["split_indices"]], [tag for _, tag in templates])
        self.assertTrue(report["sequence_consistent"])
        self.assertEqual(boundary_f1(report, set(range(2, 13))), 1.0)

    def test_blank_ambiguous_and_missing_markers_fail_closed(self):
        report = packet.classify_pdf(io.BytesIO(pdf([
            ["BANK STATEMENT", "Page 1 of 2"],
            [],
            ["BANK STATEMENT", "Page 2 of 2"],
            ["LAB REPORT", "BANK STATEMENT", "Page 1 of 1"],
            ["BANK STATEMENT"],
        ])))
        self.assertFalse(report["sequence_consistent"])
        self.assertEqual([r["start_page"] for r in report["split_indices"]], [1, 2, 3, 4, 5])
        self.assertEqual(report["review_delivery"], "not_dispatched")
        self.assertEqual({r["page_index"] for r in report["review"]}, {1, 2, 3, 4, 5})

    def test_300_ordered_pages_and_301_rejected(self):
        pages = [packet.page_evidence(f"bank statement\npage {i} of 300") for i in range(1, 301)]
        out = packet.segment(pages)
        self.assertEqual(out["split_indices"], [{"start_page": 1, "end_page": 300, "doc_type_tag": "bank_statement", "review_required": False}])
        with self.assertRaises(packet.PacketError):
            packet.segment(pages + pages[:1])
        with self.assertRaises(packet.PacketError):
            packet.classify_pdf(io.BytesIO(pdf([[]] * 301)))

    def test_invalid_and_limit_cli_failure_is_atomic(self):
        for body, opts in [(b"notpdf", []), (pdf([[], []]), ["--max-pages", "1"]), (b"%PDF-1.4\ninvalid", [])]:
            result = subprocess.run([sys.executable, str(HERE / "packet_pdf.py"), *opts],
                                    input=body, capture_output=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"")
            self.assertNotIn(b"invalid input contents", result.stderr)

    def test_low_confidence_ocr_boundary_is_not_trusted(self):
        raw = ("level\tblock_num\tpar_num\tline_num\tleft\ttop\twidth\theight\tconf\ttext\n"
               "5\t1\t1\t1\t10\t10\t100\t20\t30\tBANK STATEMENT\n"
               "5\t1\t1\t2\t10\t50\t80\t20\t95\tPage 1 of 1\n").encode()
        page = packet.ocr_evidence(raw, 800, 1000)
        self.assertEqual(page.reason, "low_confidence_boundary_evidence")
        self.assertFalse(packet.segment([page])["sequence_consistent"])
        with self.assertRaises(packet.PacketError):
            packet.ocr_evidence(raw, 20, 20)

    def test_sequence_gaps_and_conflicting_page_markers(self):
        pages = [packet.page_evidence(s) for s in (
            "bank statement\npage 1 of 3", "bank statement\npage 3 of 3",
            "bank statement\npage 1 of 2\npage 2 of 2", "bank statement\npage 1 of 1",
        )]
        out = packet.segment(pages)
        self.assertEqual([r["start_page"] for r in out["split_indices"]], [1, 2, 3, 4])
        self.assertEqual({r["page_index"] for r in out["review"]}, {1, 2, 3})


if __name__ == "__main__":
    unittest.main()
