# R34-F41 local PDF routing pilot

On Linux with Poppler utilities and util-linux installed, run
`python ocr/page-router/tools/probe_pdf.py input.pdf`. The CLI probes the
actual PDF, then emits ordered page numbers, conservative routing hints,
and aggregate glyph statistics. It does not emit the source path, text,
or PDF metadata. Image-only, sparse and suspiciously mapped pages are
routed to OCR. A readable text layer is a digital candidate, not proof
that OCR may safely be skipped.

Workers have CPU, wall time, memory and output limits; the pilot reads at
most 16 MiB and handles up to 64 pages per document. Unsupported,
encrypted or malformed PDFs fail rather than emitting partial routing
results. Use an isolated, egress-denied worker for untrusted production
inputs. The pilot does not mount the authenticated API, run the actual
OCR worker, or implement the roadmap's canonical PDFium integration.
