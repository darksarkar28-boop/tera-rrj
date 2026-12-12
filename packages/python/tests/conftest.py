"""Shared fixtures use documents shipped with the repository."""

from pathlib import Path

import pytest

from pdfocr import PdfOcr

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURES = REPO_ROOT / "integration_tests_data"


@pytest.fixture
def parser() -> PdfOcr:
    with PdfOcr(ocr_enabled=False, quiet=True) as instance:
        yield instance


@pytest.fixture
def invoice_pdf() -> Path:
    # Historical fixture name retained so callers can reuse this fixture.
    path = FIXTURES / "sample.pdf"
    assert path.is_file()
    return path


@pytest.fixture
def multi_page_pdf() -> Path:
    path = FIXTURES / "page_labels.pdf"
    assert path.is_file()
    return path
