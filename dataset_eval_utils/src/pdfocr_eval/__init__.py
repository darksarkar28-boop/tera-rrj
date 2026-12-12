"""PdfOcr Eval - Document parsing evaluation and benchmarking toolkit."""

from pdfocr_eval.providers import (
    LLMProvider,
    AnthropicProvider,
    ParserProvider,
    PdfOcrProvider,
    MarkItDownProvider,
    PyMuPDFProvider,
    PyPDFProvider,
)

__version__ = "0.1.0"
__all__ = [
    "LLMProvider",
    "AnthropicProvider",
    "ParserProvider",
    "PdfOcrProvider",
    "MarkItDownProvider",
    "PyMuPDFProvider",
    "PyPDFProvider",
]
