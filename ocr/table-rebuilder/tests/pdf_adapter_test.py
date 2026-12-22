"""Exercise actual generated PDF bytes through Poppler and the compiled Rust CLI."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
ADAPTER = HERE.parent / "pdf_table_fragments.py"
BIN = os.environ.get("RRJ_REBUILD_TABLE")


def fixture(rows_by_page):
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        (f"<< /Type /Pages /Count {len(rows_by_page)} /Kids ["
         + " ".join(f"{4 + 2*i} 0 R" for i in range(len(rows_by_page))) + "] >>").encode(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    for i, entries in enumerate(rows_by_page):
        content_id = 5 + 2 * i
        objects.append(
            (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] "
             f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_id} 0 R >>").encode()
        )
        stream = "".join(f"BT /F1 12 Tf {x} {300-y} Td ({text}) Tj ET\n" for x, y, text in entries).encode()
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream")
    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for i, obj in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf.extend(f"{i} 0 obj\n".encode() + obj + b"\nendobj\n")
    xref = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode())
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode())
    pdf.extend(f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(pdf)


HEADER = [(25, 50, "Account"), (160, 50, "Total")]
FIRST = HEADER + [(25, 85, "North Unit"), (160, 85, "12"), (25, 140, "Outside")]
SECOND = HEADER + [(25, 85, "South"), (160, 85, "8")]
ARGS = ["--columns", "20", "120", "240", "--top", "30", "--bottom", "105",
        "--header", "Account", "--header", "Total", "--format", "csv"]


class PdfTableTests(unittest.TestCase):
    def adapter(self, source, args=ARGS, join=True):
        return subprocess.run(
            [sys.executable, str(ADAPTER), *args, *(["--join-pages"] if join else [])],
            input=source, capture_output=True, timeout=12,
        )

    def render(self, source, join=True, args=ARGS):
        self.assertTrue(BIN, "Set RRJ_REBUILD_TABLE to the built rebuild-table binary")
        adapter = self.adapter(source, args, join=join)
        self.assertEqual(adapter.returncode, 0, adapter.stderr)
        rendered = subprocess.run([BIN], input=adapter.stdout, capture_output=True,
                                  check=True, timeout=10)
        return json.loads(rendered.stdout)

    def test_pdf_to_one_csv_passes_through_rust(self):
        table, = self.render(fixture([FIRST, SECOND]))
        self.assertEqual((table["first_page"], table["last_page"]), (1, 2))
        self.assertEqual(table["content"], '"Account","Total"\r\n"North Unit","12"\r\n"South","8"\r\n')

    def test_identical_headers_do_not_join_without_explicit_permission(self):
        tables = self.render(fixture([FIRST, SECOND]), join=False)
        self.assertEqual([(t["first_page"], t["last_page"]) for t in tables], [(1, 1), (2, 2)])

    def test_wrong_header_crossing_words_empty_page_and_malformed_pdf_fail_closed(self):
        for source in (
            fixture([FIRST, [(25, 50, "Other"), (160, 50, "Total"), (25, 85, "South")]]),
            fixture([HEADER + [(110, 85, "CrossBoundary"), (160, 85, "12")]]),
            fixture([FIRST, []]),
            b"not a PDF",
            fixture([FIRST] * 129),
        ):
            with self.subTest(length=len(source)):
                result = self.adapter(source)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")


    def test_infers_borderless_columns_at_different_positions_on_each_page(self):
        header_a = [(25, 50, "Cost Center"), (160, 50, "Total")]
        header_b = [(25, 50, "Cost Center"), (135, 50, "Total")]
        pdf = fixture([
            header_a + [(25, 85, "North Unit"), (160, 85, "12")],
            header_b + [(25, 85, "South"), (135, 85, "8")],
        ])
        args = ["--infer-columns", "20", "240", "--top", "30", "--bottom", "105",
                "--header", "Cost Center", "--header", "Total", "--format", "csv"]
        table, = self.render(pdf, args=args)
        self.assertEqual(table["content"], '"Cost Center","Total"\r\n"North Unit","12"\r\n"South","8"\r\n')

    def test_inference_refuses_ambiguous_or_missing_gutters_without_partial_output(self):
        args = ["--infer-columns", "20", "240", *ARGS[4:]]
        for entries in (
            HEADER + [(25, 85, "North"), (105, 85, "Bridge"), (160, 85, "12")],
            HEADER + [(45, 85, "WWWWWWWWWWWW"), (200, 85, "12")],
        ):
            with self.subTest(entries=entries):
                result = self.adapter(fixture([FIRST, entries]), args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    unittest.main()
