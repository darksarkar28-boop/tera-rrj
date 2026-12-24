"""Exercise actual generated PDF bytes through Poppler and the compiled Rust CLI."""
import json
import os
import runpy
from pathlib import Path
import subprocess
import sys
import unittest
import zlib
import xml.etree.ElementTree as ET

HERE = Path(__file__).resolve().parent
ADAPTER = HERE.parent / "pdf_table_fragments.py"
BIN = os.environ.get("RRJ_REBUILD_TABLE")


def fixture(rows_by_page, rules=None):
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
        if rules is not None:
            stream += ("1 w 0 G\n" + "".join(
                f"{x0} {300-y0} m {x1} {300-y1} l S\n"
                for x0, y0, x1, y1 in rules[i]
            )).encode()
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream")
    return pack_pdf(objects)


def pack_pdf(objects):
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


def scanned_fixture(rows_by_page):
    """Re-embed rasterized page pixels in a PDF with no text objects."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        (f"<< /Type /Pages /Count {len(rows_by_page)} /Kids ["
         + " ".join(f"{3 + 3*i} 0 R" for i in range(len(rows_by_page))) + "] >>").encode(),
    ]
    for i, entries in enumerate(rows_by_page):
        image_id, content_id = 4 + 3*i, 5 + 3*i
        raster = subprocess.run(
            ["/usr/bin/pdftoppm", "-r", "216", "-singlefile", "-"],
            input=fixture([entries]), capture_output=True, check=True, timeout=20,
        ).stdout
        magic, dims, depth, pixels = raster.split(b"\n", 3)
        width, height = map(int, dims.split())
        assert magic == b"P6" and depth == b"255" and len(pixels) == width * height * 3
        data = zlib.compress(pixels)
        objects.append(
            (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] "
             f"/Resources << /XObject << /Im0 {image_id} 0 R >> >> /Contents {content_id} 0 R >>").encode()
        )
        objects.append(
            (f"<< /Type /XObject /Subtype /Image /Width {width} /Height {height} "
             f"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /Length {len(data)} >>\nstream\n").encode()
            + data + b"\nendstream"
        )
        stream = b"q 300 0 0 300 0 0 cm /Im0 Do Q\n"
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream")
    return pack_pdf(objects)


HEADER = [(25, 50, "Account"), (160, 50, "Total")]
FIRST = HEADER + [(25, 85, "North Unit"), (160, 85, "12"), (25, 140, "Outside")]
SECOND = HEADER + [(25, 85, "South"), (160, 85, "8")]
ARGS = ["--columns", "20", "120", "240", "--top", "30", "--bottom", "105",
        "--header", "Account", "--header", "Total", "--format", "csv"]


class PdfTableTests(unittest.TestCase):
    def adapter(self, source, args=ARGS, join=True):
        return subprocess.run(
            [sys.executable, str(ADAPTER), *args, *(["--join-pages"] if join else [])],
            input=source, capture_output=True, timeout=65,
        )

    def render(self, source, join=True, args=ARGS):
        self.assertTrue(BIN, "Set RRJ_REBUILD_TABLE to the built rebuild-table binary")
        adapter = self.adapter(source, args, join=join)
        self.assertEqual(adapter.returncode, 0, adapter.stderr)
        rendered = subprocess.run([BIN], input=adapter.stdout, capture_output=True,
                                  check=True, timeout=10)
        return json.loads(rendered.stdout)

    def test_ruled_pdf_infers_rowspan_and_colspan_from_marks(self):
        # Three columns. The left body cell spans two rows and the top
        # right cell spans two columns; neither span is passed as metadata.
        headings = [(25, 50, "Group"), (105, 50, "Item"), (185, 50, "Total")]
        entries = headings + [(25, 85, "Assets"), (105, 85, "Combined"),
                              (105, 115, "Cash"), (185, 115, "12")]
        second = headings + [(25, 85, "Other"), (105, 85, "Fund"), (185, 85, "8"),
                             (25, 115, "More"), (105, 115, "Fund"), (185, 115, "4")]
        outline = [(20, 30, 260, 30), (20, 65, 260, 65), (20, 130, 260, 130),
                   (20, 30, 20, 130), (260, 30, 260, 130), (100, 30, 100, 130)]
        ruled = outline + [(100, 100, 260, 100), (180, 30, 180, 65),
                           (180, 100, 180, 130)]
        normal = outline + [(20, 100, 260, 100), (180, 30, 180, 130)]
        args = ["--columns", "20", "100", "180", "260", "--top", "30", "--bottom", "130",
                "--header", "Group", "--header", "Item", "--header", "Total", "--format", "html",
                "--ruled"]
        table, = self.render(fixture([entries, second], [ruled, normal]), args=args)
        self.assertEqual(table["content"], "<table><thead><tr><th>Group</th><th>Item</th>"
                         "<th>Total</th></tr></thead><tbody><tr><td rowspan=\"2\">Assets</td>"
                         "<td colspan=\"2\">Combined</td></tr><tr><td>Cash</td><td>12</td></tr>"
                         "<tr><td>Other</td><td>Fund</td><td>8</td></tr>"
                         "<tr><td>More</td><td>Fund</td><td>4</td></tr></tbody></table>")
        csv_args = ["csv" if a == "html" else a for a in args]
        csv_table, = self.render(fixture([entries, second], [ruled, normal]), args=csv_args)
        self.assertEqual(csv_table["content"], '"Group","Item","Total"\r\n'
                         '"Assets","Combined",""\r\n"","Cash","12"\r\n'
                         '"Other","Fund","8"\r\n"More","Fund","4"\r\n')

    def test_ruled_pdf_rejects_partial_rules_and_nonrectangular_spans(self):
        args = [*ARGS[:-1], "html", "--ruled"]
        outline = [(20, 30, 240, 30), (20, 65, 240, 65), (20, 105, 240, 105),
                   (20, 30, 20, 105), (240, 30, 240, 105)]
        for rules in (outline + [(120, 30, 120, 65), (120, 65, 120, 85)],
                      outline[:-1] + [(120, 30, 120, 105)],
                      outline + [(120, 30, 120, 65), (120, 85, 120, 105),
                                 (120, 85, 240, 85)]):
            with self.subTest(rules=rules):
                result = self.adapter(fixture([FIRST], [rules]), args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")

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


    def test_scanned_pdf_is_ocr_extracted_and_stitched_through_rust(self):
        first = HEADER + [(25, 85, "North"), (160, 85, "120")]
        second = HEADER + [(25, 85, "South"), (160, 85, "800")]
        pdf = scanned_fixture([first, second])
        # No text layer exists: the digital-only adapter must refuse it.
        digital = self.adapter(pdf)
        self.assertNotEqual(digital.returncode, 0)
        self.assertEqual(digital.stdout, b"")
        table, = self.render(pdf, args=[*ARGS, "--ocr-english"])
        self.assertEqual((table["first_page"], table["last_page"]), (1, 2))
        self.assertEqual(table["content"], '"Account","Total"\r\n"North","120"\r\n"South","800"\r\n')

    def test_ocr_missing_header_bad_pdf_and_page_budget_fail_closed(self):
        for source in (scanned_fixture([[(25, 85, "North"), (160, 85, "120")]]),
                       b"not a PDF", fixture([FIRST] * 9)):
            with self.subTest(length=len(source)):
                result = self.adapter(source, [*ARGS, "--ocr-english"])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")


    def test_ocr_confidence_gate_rejects_detected_uncertain_text(self):
        adapter = runpy.run_path(str(ADAPTER))
        namespace = adapter["NS"]
        page = ET.Element(f"{namespace}page", {"width": "300", "height": "300", "ocr": "yes"})
        word = ET.SubElement(page, f"{namespace}word", {
            "xMin": "25", "xMax": "70", "yMin": "40", "yMax": "50", "confidence": "59.9",
        })
        word.text = "Account"
        with self.assertRaisesRegex(ValueError, "low-confidence"):
            adapter["page_rows"](page, [20, 120, 240], 30, 105, 100)
        word.set("confidence", "60")
        rows, remaining = adapter["page_rows"](page, [20, 120, 240], 30, 105, 100)
        self.assertEqual(rows, [["Account", ""]])
        self.assertEqual(remaining, 99)


    def test_auto_region_finds_shifted_table_and_ignores_separated_title_footer(self):
        first = [(25, 20, "Statement")] + HEADER + [
            (25, 85, "North"), (160, 85, "120"),
            (25, 115, "East"), (160, 115, "300"), (25, 180, "Footer")
        ]
        second = [(25, 25, "Continuation"), (25, 70, "Account"), (135, 70, "Total"),
                  (25, 105, "South"), (135, 105, "800"), (25, 180, "Footer")]
        args = ["--auto-region", "--header", "Account", "--header", "Total", "--format", "csv"]
        table, = self.render(fixture([first, second]), args=args)
        self.assertEqual(table["content"], '"Account","Total"\r\n"North","120"\r\n"East","300"\r\n"South","800"\r\n')

    def test_auto_region_rejects_duplicate_headers_and_ambiguous_nearby_rows(self):
        args = ["--auto-region", "--header", "Account", "--header", "Total", "--format", "csv"]
        for entries in (
            FIRST + [(25, 170, "Account"), (160, 170, "Total"), (25, 205, "North"), (160, 205, "120")],
            HEADER + [(25, 85, "North"), (160, 85, "120"), (25, 110, "Unaligned")],
            HEADER + [(25, 150, "North"), (160, 150, "120")],
            HEADER + [(25, 85, "North"), (160, 85, "120"), (25, 170, "South"), (160, 170, "800")],
        ):
            with self.subTest(entries=entries):
                result = self.adapter(fixture([FIRST, entries]), args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")

    def test_auto_region_from_image_only_pdf(self):
        first = [(25, 20, "Statement")] + HEADER + [
            (25, 85, "North"), (160, 85, "120"), (25, 170, "Footer")
        ]
        second = HEADER + [(25, 85, "South"), (160, 85, "800")]
        pdf = scanned_fixture([first, second])
        args = ["--auto-region", "--header", "Account", "--header", "Total",
                "--format", "csv", "--ocr-english"]
        table, = self.render(pdf, args=args)
        self.assertEqual(table["content"], '"Account","Total"\r\n"North","120"\r\n"South","800"\r\n')


if __name__ == "__main__":
    unittest.main()
