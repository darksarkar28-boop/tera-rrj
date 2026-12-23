import hashlib
import json
import os
import subprocess
import sys
import unittest
import zlib
from pathlib import Path

import invoice_pdf

HERE = Path(__file__).resolve().parent
BIN = os.environ.get("INVOICE_RECONCILER", str(HERE / "target/debug/reconcile-invoice"))


def pdf(lines, image=None):
    """Independent synthetic PDF writer, or image-only wrapper for scanned fixture."""
    def stream(data, extra=b""):
        return b"<< /Length " + str(len(data)).encode() + b" " + extra + b" >>\nstream\n" + data + b"\nendstream"

    if image is None:
        content = b"BT /F1 23 Tf 50 735 Td " + b" ".join(
            b"(" + line.encode("ascii") + b") Tj 0 -43 Td" for line in lines) + b" ET"
        resource = b"/Font << /F1 4 0 R >>"
        asset = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    else:
        w, h, pixels = image
        content = b"q 612 0 0 792 0 0 cm /Im0 Do Q"
        resource = b"/XObject << /Im0 4 0 R >>"
        asset = stream(zlib.compress(pixels), f"/Type /XObject /Subtype /Image /Width {w} /Height {h} /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode".encode())
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Count 1 /Kids [3 0 R] >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << " + resource + b" >> /Contents 5 0 R >>",
               asset, stream(content)]
    out = b"%PDF-1.4\n"
    offsets = []
    for i, obj in enumerate(objects, 1):
        offsets.append(len(out))
        out += str(i).encode() + b" 0 obj\n" + obj + b"\nendobj\n"
    start = len(out)
    out += b"xref\n0 6\n0000000000 65535 f \n" + b"".join(f"{p:010d} 00000 n \n".encode() for p in offsets)
    return out + f"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode()


def scan(lines):
    raw = subprocess.check_output(["/usr/bin/pdftoppm", "-singlefile", "-scale-to", "1400", "-gray", "-"],
                                  input=pdf(lines), stderr=subprocess.DEVNULL)
    _, dims, _, pixels = raw.split(b"\n", 3)
    return pdf([], (*map(int, dims.split()), pixels))


def fixture(heading="INVOICE", currency="USD", tax_id=None):
    return [heading, "Vendor: ACME DATA INC", "Document Number: INV-42", f"Currency: {currency}",
            *([f"Tax ID: {tax_id}"] if tax_id else []),
            "Description Quantity Unit Price Total",
            "Consulting 0.335 1.00 0.34", "Hosting 2 2.50 5.00",
            "Subtotal: 5.34", "Tax: 0.53", "Discount: 0.10", "Grand Total: 5.77"]


def invoke(body):
    result = subprocess.run([sys.executable, str(HERE / "invoice_pdf.py"), "--reconciler", BIN],
                            input=body, capture_output=True)
    if result.returncode:
        raise AssertionError(result.stderr.decode())
    return json.loads(result.stdout)


class InvoiceTests(unittest.TestCase):
    def assert_evidence(self, report):
        self.assertFalse(report["posting_authorized"])
        self.assertTrue(report["review_required"])
        self.assertEqual(report["review_delivery"], "not_dispatched")
        spans = list(report["field_evidence"].values()) + [
            span for row in report["fields"]["line_items"] for span in row["evidence"].values()]
        for span in spans:
            x0, y0, x1, y1 = span["bbox"]
            self.assertTrue(0 <= x0 < x1 <= report["raster_width"])
            self.assertTrue(0 <= y0 < y1 <= report["raster_height"])
            self.assertEqual(span["page_index"], 1)

    def test_actual_image_only_invoice_and_independent_fields(self):
        body = scan(fixture())
        report = invoke(body)
        expected = {"document_kind": "invoice", "vendor_name": "ACME DATA INC", "invoice_number": "INV-42",
                    "currency": "USD", "subtotal_cents": 534, "tax_amount_cents": 53,
                    "discount_amount_cents": 10, "grand_total_cents": 577}
        fields = report["fields"]
        self.assertEqual({k: fields[k] for k in expected}, expected)
        expected_rows = [{"description": "Consulting", "quantity": "0.335", "unit_price_cents": 100,
                          "line_total_cents": 34}, {"description": "Hosting", "quantity": "2",
                          "unit_price_cents": 250, "line_total_cents": 500}]
        self.assertEqual([{k: v for k, v in r.items() if k != "evidence"} for r in fields["line_items"]], expected_rows)
        self.assertEqual(report["source_sha256"], hashlib.sha256(body).hexdigest())
        self.assertEqual(report["review_reasons"], [])
        self.assertTrue(report["arithmetic"]["arithmetic_reconciled"])
        self.assertEqual(report["arithmetic"]["computed_line_sum_cents"], 534)
        self.assertEqual(report["arithmetic"]["computed_grand_total_cents"], 577)
        self.assertEqual(report["arithmetic"]["normalized_vendor_name"], "acme data")
        self.assert_evidence(report)
        print("independent scanned invoice fixture: 8 header fields + 8 row fields = 16/16 exact")

    def test_four_actual_pdf_types(self):
        for heading, kind, currency, tax_id in [
            ("RECEIPT", "receipt", "USD", None), ("PURCHASE ORDER", "purchase_order", "USD", None),
            ("GST INVOICE", "gst_invoice", "INR", "27AABCU9603R1ZM"),
            ("VAT INVOICE", "vat_invoice", "EUR", "DE123456789")]:
            with self.subTest(kind=kind):
                report = invoke(pdf(fixture(heading, currency, tax_id)))
                self.assertEqual(report["fields"]["document_kind"], kind)
                expected = {"document_kind": kind, "vendor_name": "ACME DATA INC", "invoice_number": "INV-42",
                            "currency": currency, "subtotal_cents": 534, "tax_amount_cents": 53,
                            "discount_amount_cents": 10, "grand_total_cents": 577}
                fields = report["fields"]
                self.assertEqual({k: fields[k] for k in expected}, expected)
                self.assertEqual(fields.get("vendor_tax_id"), tax_id)
                expected_rows = [
                    {"description": "Consulting", "quantity": "0.335", "unit_price_cents": 100, "line_total_cents": 34},
                    {"description": "Hosting", "quantity": "2", "unit_price_cents": 250, "line_total_cents": 500}]
                self.assertEqual([{k: v for k, v in r.items() if k != "evidence"} for r in fields["line_items"]], expected_rows)
                self.assertEqual(report["review_reasons"], [])
                self.assertTrue(report["arithmetic"]["arithmetic_reconciled"])
                self.assertFalse(report["arithmetic"]["tax_id_registration_verified"])
                self.assert_evidence(report)
        print("four additional PDF types: 66/66 independently asserted header and row fields")

    def test_actual_mismatch_and_missing_fields_review(self):
        lines = fixture()
        lines[-1] = "Grand Total: 9.99"
        result = invoke(pdf(lines))
        self.assertIsNone(result["arithmetic"])
        self.assertIn("arithmetic_or_currency_or_tax_shape_rejected", result["review_reasons"])
        self.assertFalse(result["posting_authorized"])
        result = invoke(pdf([x for x in fixture() if not x.startswith("Discount:")]))
        self.assertIsNone(result["arithmetic"])
        self.assertIn("missing_required_source_fields", result["review_reasons"])

    def test_ambiguous_and_duplicate_metadata_never_certifies(self):
        lines = fixture()
        lines.insert(3, "Vendor: SECOND VENDOR")
        result = invoke(pdf(lines))
        self.assertIn("duplicate_field", result["review_reasons"])
        self.assertIsNone(result["arithmetic"])
        result = invoke(pdf(fixture(currency="JPY")))
        self.assertIsNone(result["arithmetic"])
        self.assertIn("arithmetic_or_currency_or_tax_shape_rejected", result["review_reasons"])

    def test_invalid_pdf_atomic_and_low_confidence_geometry(self):
        result = subprocess.run([sys.executable, str(HERE / "invoice_pdf.py"), "--reconciler", BIN],
                                input=b"%PDF-1.4\nmalformed", capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        fields, _, reasons = invoice_pdf.extract([[(1, 1, 50, 10, "INVOICE", 10)]])
        self.assertIn("low_confidence_source", reasons)
        self.assertIn("missing_required_source_fields", reasons)
        self.assertEqual(fields["document_kind"], "invoice")
        with self.assertRaises(invoice_pdf.InputError):
            invoice_pdf.words_from_tsv(b"bad", 100, 100)


if __name__ == "__main__":
    unittest.main()
