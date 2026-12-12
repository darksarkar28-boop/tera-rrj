"""Native SDK parsing, configuration, output, and error regression checks."""

import asyncio
from dataclasses import fields
from pathlib import Path

import pytest

from pdfocr import PdfOcr, PdfOcrConfig, ParsedPage, ParseError, ParseResult, TextItem, WordBox, search_items


def test_parse_returns_parse_result(parser, invoice_pdf):
    result = parser.parse(invoice_pdf)
    assert isinstance(result, ParseResult)
    assert result.num_pages == len(result.pages) == 1
    assert result.total_pages == 1


def test_parse_has_text(parser, invoice_pdf):
    assert "Sample" in parser.parse(invoice_pdf).text


def test_path_and_bytes_match(parser, invoice_pdf):
    assert parser.parse(invoice_pdf).text == parser.parse(invoice_pdf.read_bytes()).text


@pytest.mark.asyncio
async def test_aparse_path(parser, invoice_pdf):
    result = await parser.aparse(invoice_pdf)
    assert result.text == parser.parse(invoice_pdf).text


@pytest.mark.asyncio
async def test_aparse_bytes(parser, invoice_pdf):
    result = await parser.aparse(invoice_pdf.read_bytes())
    assert result.text == parser.parse(invoice_pdf).text


def test_page_fields(parser, invoice_pdf):
    page = parser.parse(invoice_pdf).pages[0]
    assert isinstance(page, ParsedPage)
    assert page.page_num == 1
    assert page.width > 0 and page.height > 0
    assert isinstance(page.text, str)


def test_text_item_fields(parser, invoice_pdf):
    items = parser.parse(invoice_pdf).pages[0].text_items
    assert items
    assert all(isinstance(item, TextItem) for item in items)
    for item in items:
        assert isinstance(item.text, str)
        assert all(isinstance(value, (int, float)) for value in (item.x, item.y, item.width, item.height))
        assert item.width >= 0 and item.height >= 0


def test_font_metadata(invoice_pdf):
    result = PdfOcr(ocr_enabled=False, extract_text_metadata=True).parse(invoice_pdf)
    assert any(item.font_name and item.font_size for item in result.pages[0].text_items)


def test_word_bounding_boxes(invoice_pdf):
    result = PdfOcr(ocr_enabled=False, emit_word_boxes=True).parse(invoice_pdf)
    words = [word for item in result.pages[0].text_items for word in item.words]
    assert words
    assert all(isinstance(word, WordBox) and word.width > 0 and word.height > 0 for word in words)


def test_word_boxes_default_off(parser, invoice_pdf):
    assert all(not item.words for item in parser.parse(invoice_pdf).pages[0].text_items)


def test_invalid_output_format():
    with pytest.raises(ValueError, match="output_format"):
        PdfOcr(output_format="yaml")


def test_target_pages(multi_page_pdf):
    result = PdfOcr(ocr_enabled=False, target_pages="2").parse(multi_page_pdf)
    assert result.num_pages == 1
    assert result.pages[0].page_num == 2
    assert result.total_pages > 1


def test_max_pages(multi_page_pdf):
    result = PdfOcr(ocr_enabled=False, max_pages=1).parse(multi_page_pdf)
    assert result.num_pages == 1
    assert result.total_pages > 1


def test_get_page(parser, invoice_pdf):
    result = parser.parse(invoice_pdf)
    assert result.get_page(1) is result.pages[0]
    assert result.get_page(999) is None


def test_multi_page_text_joined(parser, multi_page_pdf):
    result = parser.parse(multi_page_pdf)
    assert result.num_pages > 1
    assert result.text == "\n\n".join(page.text for page in result.pages)


def test_resolved_config():
    parser = PdfOcr(ocr_enabled=False, max_pages=3, ocr_language="eng", extract_form_fields=True, keep_clipped_text=True, render_form_fields=True)
    config = parser.get_config()
    assert isinstance(config, PdfOcrConfig)
    assert not config.ocr_enabled
    assert config.max_pages == 3 and config.ocr_language == "eng"
    assert config.extract_form_fields
    assert config.keep_clipped_text
    assert config.render_form_fields
    native = parser._native.config
    native_fields = {name for name in dir(native) if not name.startswith("_")}
    public_fields = {field.name for field in fields(PdfOcrConfig)}
    assert native_fields == public_fields
    for name in public_fields:
        assert getattr(config, name) == getattr(native, name), name


def test_markdown_and_blocks(invoice_pdf):
    result = PdfOcr(ocr_enabled=False, output_format="markdown", extract_blocks=True).parse(invoice_pdf)
    assert result.pages[0].markdown
    assert result.pages[0].blocks
    assert any(block.text for block in result.pages[0].blocks)


def test_search(parser, invoice_pdf):
    items = parser.parse(invoice_pdf).pages[0].text_items
    matches = search_items(items, "Sample")
    assert matches
    assert matches[0].width > 0 and matches[0].height > 0


def test_document_metadata(invoice_pdf):
    result = PdfOcr(ocr_enabled=False, extract_document_metadata=True).parse(invoice_pdf)
    assert result.doc_meta is not None
    assert result.doc_meta.file_version is not None
    assert result.doc_meta.raw_file_size == invoice_pdf.stat().st_size


def test_invalid_bytes(parser):
    with pytest.raises(ParseError):
        parser.parse(b"not a PDF")


def test_file_not_found(parser):
    with pytest.raises(FileNotFoundError):
        parser.parse("/nonexistent/file.pdf")


@pytest.mark.asyncio
async def test_file_not_found_async(parser):
    with pytest.raises(FileNotFoundError):
        await parser.aparse("/nonexistent/file.pdf")


@pytest.mark.asyncio
async def test_concurrent_parses(parser, invoice_pdf):
    results = await asyncio.gather(*(parser.aparse(invoice_pdf) for _ in range(3)))
    assert all(result.text == results[0].text for result in results)
