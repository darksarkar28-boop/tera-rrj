"""Rendering and provider integration regressions use tracked PDF fixtures."""

import struct
from pathlib import Path

import pytest

from pdfocr_eval.processing import pdf_to_images, process_file
from pdfocr_eval.providers import PdfOcrProvider, PdfInspectorProvider

FIXTURE = Path(__file__).resolve().parents[2] / "integration_tests_data" / "sample.pdf"


def test_pdf_to_images_uses_native_png_bytes(tmp_path):
    paths = pdf_to_images(FIXTURE, tmp_path, dpi=72)
    assert len(paths) == 1
    data = paths[0].read_bytes()
    assert data.startswith(b"\x89PNG\r\n\x1a\n")
    assert struct.unpack(">II", data[16:24]) == (612, 792)


def test_pdf_to_images_honors_dpi(tmp_path):
    low = pdf_to_images(FIXTURE, tmp_path / "low", dpi=72)[0].read_bytes()
    high = pdf_to_images(FIXTURE, tmp_path / "high", dpi=144)[0].read_bytes()
    low_dims = struct.unpack(">II", low[16:24])
    high_dims = struct.unpack(">II", high[16:24])
    assert high_dims == tuple(dimension * 2 for dimension in low_dims)


def test_pdfocr_provider_real_fixture():
    text = PdfOcrProvider().extract_text(FIXTURE)
    assert "Sample" in text and "PDF" in text


def test_missing_external_binary_reports_install_command(monkeypatch):
    monkeypatch.setattr("pdfocr_eval.providers.parsers.pdf_inspector.shutil.which", lambda _: None)
    with pytest.raises(RuntimeError, match="cargo install pdf-inspector"):
        PdfInspectorProvider().extract_text(FIXTURE)


def test_pdf2md_adapter_passes_raw_flag(monkeypatch):
    import subprocess
    calls = []
    monkeypatch.setattr("pdfocr_eval.providers.parsers.pdf_inspector.shutil.which", lambda _: "/tools/pdf2md")
    def run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 0, stdout="# Sample", stderr="")
    monkeypatch.setattr("pdfocr_eval.providers.parsers.pdf_inspector.subprocess.run", run)
    assert PdfInspectorProvider(timeout=12).extract_text(FIXTURE) == "# Sample"
    args, kwargs = calls[0]
    assert args == ["/tools/pdf2md", str(FIXTURE.resolve()), "--raw"]
    assert kwargs["check"] and kwargs["timeout"] == 12
