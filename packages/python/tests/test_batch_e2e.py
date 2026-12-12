"""Bounded-memory native page batches preserve page ranges and text."""

import pytest

from pdfocr import PdfOcr, ParseBatch, ParseError


def test_batches_cover_document(parser, multi_page_pdf):
    full = parser.parse(multi_page_pdf)
    batches = list(parser.parse_batches(multi_page_pdf, batch_size=1))
    assert len(batches) == full.num_pages > 1
    assert all(isinstance(batch, ParseBatch) for batch in batches)
    assert [batch.start_page for batch in batches] == list(range(1, full.num_pages + 1))
    assert all(batch.start_page == batch.end_page for batch in batches)
    assert all(batch.total_pages == full.total_pages for batch in batches)


def test_batch_pages_match_parse(parser, multi_page_pdf):
    full = parser.parse(multi_page_pdf)
    batches = list(parser.parse_batches(multi_page_pdf, batch_size=1))
    assert [page.text for batch in batches for page in batch.result.pages] == [page.text for page in full.pages]


def test_batch_bytes_match_path(parser, multi_page_pdf):
    path_batches = list(parser.parse_batches(multi_page_pdf, batch_size=2))
    bytes_batches = list(parser.parse_batches(multi_page_pdf.read_bytes(), batch_size=2))
    assert [batch.result.text for batch in path_batches] == [batch.result.text for batch in bytes_batches]
    assert [(batch.start_page, batch.end_page) for batch in path_batches] == [(batch.start_page, batch.end_page) for batch in bytes_batches]


def test_batch_max_pages(multi_page_pdf):
    batches = list(PdfOcr(ocr_enabled=False, max_pages=2).parse_batches(multi_page_pdf, batch_size=1))
    assert len(batches) == 2
    assert batches[-1].end_page == 2


def test_batch_missing_file_raises_eagerly(parser):
    with pytest.raises(FileNotFoundError):
        parser.parse_batches("/nonexistent/file.pdf")


def test_batch_target_pages_conflict(multi_page_pdf):
    with pytest.raises(ParseError, match="target_pages"):
        PdfOcr(ocr_enabled=False, target_pages="1").parse_batches(multi_page_pdf)


def test_batch_invalid_input(parser):
    with pytest.raises(ParseError):
        parser.parse_batches(b"invalid PDF")
