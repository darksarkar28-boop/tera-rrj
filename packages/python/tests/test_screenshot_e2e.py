"""Native page rendering returns PNG bytes with spatial information."""

import struct

import pytest

from pdfocr import PdfOcr, ScreenshotResult


def test_screenshot_returns_list(parser, invoice_pdf):
    results = parser.screenshot(invoice_pdf)
    assert isinstance(results, list) and results
    assert all(isinstance(result, ScreenshotResult) for result in results)


def test_screenshot_fields(parser, invoice_pdf):
    result = parser.screenshot(invoice_pdf)[0]
    assert result.page_num == 1
    assert result.width > 0 and result.height > 0
    assert not result.is_solid_fill


def test_png_bytes_match_dimensions(parser, invoice_pdf):
    result = parser.screenshot(invoice_pdf)[0]
    assert result.image_bytes.startswith(b"\x89PNG\r\n\x1a\n")
    assert struct.unpack(">II", result.image_bytes[16:24]) == (result.width, result.height)


def test_target_pages(parser, multi_page_pdf):
    results = parser.screenshot(multi_page_pdf, page_numbers=[2])
    assert len(results) == 1 and results[0].page_num == 2


def test_all_pages(parser, multi_page_pdf):
    results = parser.screenshot(multi_page_pdf)
    assert len(results) == parser.parse(multi_page_pdf).total_pages > 1
    assert [result.page_num for result in results] == list(range(1, len(results) + 1))


def test_dpi_controls_size(invoice_pdf):
    low = PdfOcr(ocr_enabled=False, dpi=72).screenshot(invoice_pdf)[0]
    high = PdfOcr(ocr_enabled=False, dpi=144).screenshot(invoice_pdf)[0]
    assert high.width == low.width * 2 and high.height == low.height * 2


def test_screenshot_file_not_found(parser):
    with pytest.raises(FileNotFoundError):
        parser.screenshot("/nonexistent/file.pdf")


def test_extract_screenshots_during_parse(invoice_pdf):
    result = PdfOcr(ocr_enabled=False, extract_screenshots=True).parse(invoice_pdf)
    assert len(result.screenshots) == 1
    assert result.screenshots[0].image_bytes.startswith(b"\x89PNG")


def test_image_conversion_screenshot(parser):
    from .conftest import FIXTURES
    result = parser.screenshot(FIXTURES / "receipt.png")[0]
    assert result.width > 0 and result.height > 0
    assert result.image_bytes.startswith(b"\x89PNG")
