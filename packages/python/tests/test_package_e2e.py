"""Renamed package metadata, lazy exports, and installed CLI integration."""

import json
import subprocess
import sys
from importlib.metadata import version

import pytest

import pdfocr
from pdfocr import PdfOcr, models


def test_distribution_version_and_lazy_exports():
    assert pdfocr.__version__ == version("pdfocr") == "2.21.3"
    assert pdfocr.PdfOcr is PdfOcr
    assert "PdfOcr" in dir(pdfocr)
    assert repr(PdfOcr(ocr_enabled=False)) == "PdfOcr()"
    with pytest.raises(AttributeError):
        getattr(pdfocr, "missing_export")


def test_installed_cli_version():
    result = subprocess.run([sys.executable, "-m", "pdfocr.cli", "--version"], check=True, capture_output=True, text=True)
    assert result.stdout.strip() == "pdfocr 2.21.3"


def test_cli_json_matches_sdk(invoice_pdf, tmp_path):
    output = tmp_path / "parsed.json"
    subprocess.run([sys.executable, "-m", "pdfocr.cli", "parse", str(invoice_pdf), "--no-ocr", "--format", "json", "-q", "-o", str(output)], check=True, capture_output=True, text=True)
    result = json.loads(output.read_text())
    expected = PdfOcr(ocr_enabled=False).parse(invoice_pdf)
    assert result["total_pages"] == expected.total_pages
    assert result["pages"][0]["text"] == expected.pages[0].text
    assert result["pages"][0]["text_items"]


def test_model_inventory_is_local():
    inventory = models.list()
    assert isinstance(inventory, list)
    assert all(isinstance(model, models.InstalledModel) for model in inventory)
