#!/usr/bin/env python3
"""Extract a conservative one-page English invoice/receipt/PO from actual PDF bytes."""
import argparse
import csv
import hashlib
import io
import json
import math
import os
import re
import resource
import subprocess
import sys
import time

MAX_PDF = 32 * 1024 * 1024
MAX_RASTER = 2048 * 2048 + 1024
MAX_TEXT = 512 * 1024
MONEY = re.compile(r"(?:0|[1-9][0-9]{0,10})\.[0-9]{2}")
QTY = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.[0-9]{1,6})?")
KINDS = {"invoice": "invoice", "receipt": "receipt", "purchase order": "purchase_order",
         "gst invoice": "gst_invoice", "vat invoice": "vat_invoice"}
FIELDS = {"vendor": "vendor_name", "document number": "invoice_number", "invoice number": "invoice_number",
          "receipt number": "invoice_number", "po number": "invoice_number", "currency": "currency",
          "tax id": "vendor_tax_id", "gstin": "vendor_tax_id", "vat id": "vendor_tax_id",
          "subtotal": "subtotal_cents", "tax": "tax_amount_cents", "discount": "discount_amount_cents",
          "grand total": "grand_total_cents"}
REQUIRED = {"vendor_name", "invoice_number", "currency", "subtotal_cents", "tax_amount_cents",
            "discount_amount_cents", "grand_total_cents"}


class InputError(Exception):
    """Constant parser or runtime error; no source text in diagnostics."""


def anonymous(name):
    return os.fdopen(os.memfd_create(name, os.MFD_CLOEXEC), "w+b")


def bounded(argv, source, cap, deadline, *, allow_rejection=False):
    seconds = min(20, deadline - time.monotonic())
    if seconds <= 0:
        raise InputError("invoice processing deadline exceeded")

    def limits():
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_AS, (768 * 1024**2,) * 2)
        resource.setrlimit(resource.RLIMIT_FSIZE, (cap, cap))
        resource.setrlimit(resource.RLIMIT_CPU, (18, 19))

    with anonymous("invoice-output") as output:
        source.seek(0)
        try:
            process = subprocess.run(
                argv, stdin=source, stdout=output, stderr=subprocess.DEVNULL, cwd="/",
                env={"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C",
                     "OMP_THREAD_LIMIT": "1", "HOME": "/nonexistent"},
                timeout=seconds, preexec_fn=limits, check=False)
        except (OSError, subprocess.TimeoutExpired, subprocess.SubprocessError):
            raise InputError("local invoice engine unavailable or timed out") from None
        if process.returncode != 0:
            if allow_rejection and process.returncode == 2:
                return None
            raise InputError("local invoice engine failed or exceeded limits")
        output.seek(0)
        data = output.read(cap + 1)
        if len(data) >= cap:
            raise InputError("local invoice output exceeded limit")
        return data


def words_from_tsv(raw, width, height):
    try:
        rows = csv.DictReader(io.StringIO(raw.decode("utf-8", errors="strict")), delimiter="\t")
        fields = {"level", "block_num", "par_num", "line_num", "left", "top", "width", "height", "conf", "text"}
        if not fields.issubset(rows.fieldnames or []):
            raise ValueError
        lines = {}
        for row in rows:
            if row["level"] != "5" or not row["text"].strip():
                continue
            x, y, w, h = (int(row[k]) for k in ("left", "top", "width", "height"))
            conf = float(row["conf"])
            if not (0 <= x < x+w <= width and 0 <= y < y+h <= height
                    and math.isfinite(conf) and 0 <= conf <= 100):
                raise ValueError
            key = tuple(int(row[k]) for k in ("block_num", "par_num", "line_num"))
            lines.setdefault(key, []).append((x, y, x+w, y+h, row["text"], conf))
        ordered = sorted(lines.values(), key=lambda line: (min(w[1] for w in line), min(w[0] for w in line)))
        return [sorted(line) for line in ordered]
    except (KeyError, ValueError, TypeError, AttributeError, UnicodeError):
        raise InputError("invalid OCR coordinates or confidence") from None


def span(words):
    return {"page_index": 1, "bbox": [min(w[0] for w in words), min(w[1] for w in words),
                                      max(w[2] for w in words), max(w[3] for w in words)],
            "min_ocr_confidence": round(min(w[5] for w in words), 2)}


def cents(value):
    if not MONEY.fullmatch(value):
        raise ValueError("ambiguous money")
    whole, fractional = value.split(".")
    return int(whole) * 100 + int(fractional)


def extract(lines):
    """No inferred currency, totals, missing discounts, or unrecognized table rows."""
    fields, evidence, rows, reasons = {}, {}, [], set()
    in_table = False
    table_seen = False
    heading = False
    for i, words in enumerate(lines):
        text = " ".join(w[4] for w in words)
        lower = text.casefold()
        if min(w[5] for w in words) < 65:
            reasons.add("low_confidence_source")
        if i == 0 and lower in KINDS:
            heading = True
            fields["document_kind"] = KINDS[lower]
            evidence["document_kind"] = span(words)
            continue
        if lower == "description quantity unit price total":
            if table_seen:
                reasons.add("duplicate_table")
            table_seen = in_table = True
            continue
        if ":" in text:
            label, value = (piece.strip() for piece in text.split(":", 1))
            key = FIELDS.get(label.casefold())
            if key is not None:
                if key == "subtotal_cents":
                    in_table = False
                elif key.endswith("_cents") and in_table:
                    reasons.add("totals_before_subtotal")
                    in_table = False
                if key in fields:
                    reasons.add("duplicate_field")
                    continue
                if not value:
                    reasons.add("empty_field")
                    continue
                try:
                    fields[key] = cents(value) if key.endswith("_cents") else value
                    evidence[key] = span(words)
                except ValueError:
                    reasons.add("ambiguous_money")
                continue
        if in_table:
            tokens = [w[4] for w in words]
            if len(tokens) < 4 or not QTY.fullmatch(tokens[-3]):
                reasons.add("unrecognized_line_row")
                continue
            try:
                row = {"description": " ".join(tokens[:-3]), "quantity": tokens[-3],
                       "unit_price_cents": cents(tokens[-2]), "line_total_cents": cents(tokens[-1])}
                row["evidence"] = {key: span(group) for key, group in
                                   (("description", words[:-3]), ("quantity", words[-3:-2]),
                                    ("unit_price_cents", words[-2:-1]), ("line_total_cents", words[-1:]))}
                rows.append(row)
            except ValueError:
                reasons.add("unrecognized_line_row")
        else:
            reasons.add("unrecognized_source_line")
    if not heading or not REQUIRED.issubset(fields) or not table_seen or in_table or not rows:
        reasons.add("missing_required_source_fields")
    if fields.get("document_kind") in {"gst_invoice", "vat_invoice"} and "vendor_tax_id" not in fields:
        reasons.add("missing_tax_identifier")
    fields["line_items"] = rows
    return fields, evidence, reasons


def process(source, reconciler):
    deadline = time.monotonic() + 60
    with anonymous("invoice-input") as pdf:
        body = source.read(MAX_PDF + 1)
        if len(body) > MAX_PDF or not body.startswith(b"%PDF-"):
            raise InputError("invalid or oversized PDF")
        digest = hashlib.sha256(body).hexdigest()
        pdf.write(body)
        del body
        info = bounded(["/usr/bin/pdfinfo", "-"], pdf, MAX_TEXT, deadline)
        if not re.search(rb"^Pages:\s+1\s*$", info, re.M) or not re.search(rb"^Encrypted:\s+no\s*$", info, re.M):
            raise InputError("only unencrypted single-page PDFs are supported")
        raster = bounded(["/usr/bin/pdftoppm", "-singlefile", "-scale-to", "2048", "-gray", "-"],
                         pdf, MAX_RASTER, deadline)
    match = re.match(rb"P5\s+(\d+)\s+(\d+)\s+255\n", raster)
    if not match:
        raise InputError("invalid raster")
    width, height = map(int, match.groups())
    if not (1 <= width <= 2048 and 1 <= height <= 2048 and len(raster) - match.end() == width*height):
        raise InputError("invalid raster dimensions")
    with anonymous("invoice-raster") as image:
        image.write(raster)
        ocr = bounded(["/usr/bin/tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6", "tsv"],
                      image, MAX_TEXT, deadline)
    fields, evidence, reasons = extract(words_from_tsv(ocr, width, height))
    arithmetic = None
    if not reasons:
        request = dict(fields, document_id=digest, cents_tolerance=2)
        request["line_items"] = [{k: v for k, v in row.items() if k != "evidence"} for row in fields["line_items"]]
        with anonymous("invoice-fields") as metadata:
            metadata.write(json.dumps(request, ensure_ascii=False).encode())
            raw = bounded([reconciler], metadata, MAX_TEXT, deadline, allow_rejection=True)
        if raw is None:
            reasons.add("arithmetic_or_currency_or_tax_shape_rejected")
        else:
            try:
                arithmetic = json.loads(raw)
            except (ValueError, UnicodeError):
                raise InputError("invalid reconciliation result") from None
            if arithmetic.get("arithmetic_reconciled") is not True or arithmetic.get("posting_authorized") is not False:
                raise InputError("invalid reconciliation result")
    return {"source_sha256": digest, "page_index": 1, "raster_width": width, "raster_height": height,
            "engine": "poppler_tesseract_explicit_template_v1", "fields": fields, "field_evidence": evidence,
            "arithmetic": arithmetic, "review_required": True, "review_reasons": sorted(reasons),
            "posting_authorized": False, "review_delivery": "not_dispatched"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reconciler", required=True, help="Trusted compiled reconcile-invoice binary")
    args = parser.parse_args()
    try:
        report = process(sys.stdin.buffer, os.path.abspath(args.reconciler))
    except InputError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
