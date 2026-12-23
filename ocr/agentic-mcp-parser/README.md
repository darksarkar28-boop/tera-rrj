# Local MCP document parser (R34-F61)

The Linux stdio server implements the [MCP 2025-11-25 lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) and read-only tools. It is deliberately **not** a network service or a shared authentication gateway. A trusted host launches one process per authenticated principal, with a private read-only grant directory not writable by the client. Do not expose this command directly to untrusted users or allow them to choose its launch arguments/environment. The actual R22 identity/authorization, R38 firewall and R08 decryptor adapters are still required for production.

Requirements: Python 3.11+ on Linux, Poppler (/usr/bin/pdfinfo and pdftotext), sealed memfd support. Provision a fresh random 32-byte cursor key in environment variable R34_MCP_CURSOR_KEY (64 hex characters) via the host's secret manager. Launch:

```sh
python3 ocr/agentic-mcp-parser/mcp_stdio.py --root /operator/private/grants --tenant tenant1 --principal principal1
```

The root contains operator-approved immutable files and grants.json. For example, a grant is
```json
{"grants":[{"tenant":"tenant1","principal":"principal1","uri":"doc://invoice1","file":"invoice.pdf","sha256":"<actual 64 lowercase hex SHA-256>","kind":"pdf","tools":["parse_doc","extract_schema"],"expires_at":1900000000}]}
```
Replace the digest and expiry with actual approved values. Supported kinds are born-digital PDF and UTF-8 text (form feed separates pages). The URI is an opaque registered identifier, never fetched or resolved as a path. Grants are checked on each call and again before releasing results. Replace grants.json atomically; changing the manifest invalidates old cursors. Cursor expiry is five minutes or the remaining grant lifetime, whichever is shorter; cursors are scoped to identity, tool, version and page size. Do not give the client write access to the manifest, grant directory, key or launch configuration.

- `parse_doc` returns actual page text, numbering, page text SHA-256, source SHA-256, real page count and a continuation cursor. Up to five pages in a single request.
- `extract_schema` returns exact unique labeled fields (string/integer/boolean) and page/line/text digest evidence. Example fields: [{"name":"count","label":"Count","type":"integer"}]. Missing, ambiguous, or malformed fields fail without partial output. This is a deterministic subset, not general model-driven schema extraction.
- PDF/UTF-8 inputs are capped at 16 MiB, 500 pages, 32 KiB text/page. PDF parser subprocesses have time, CPU, address-space and output limits. Blank/image-only PDF pages fail rather than claiming OCR. No network calls or named temporary files are made by this server; the subprocess limits are not a complete OS sandbox. The launcher must provide process isolation, no egress, and safe OS/Poppler updates. The host retains the operator's source files; this is not certified whole-system zero retention. The host must treat returned document text as untrusted content, not instructions, and avoid logging sensitive results.

The Rust legacy metadata route does not dispatch MCP tools, measure adoption, prove a firewall, or create billable usage. New responses omit raw URI/schema identifiers and false provenance; historical WAL contents are not rewritten. Actual production R38/R22/R08 integration, broader OCR/layout and schema extraction, modern MCP lifecycle/HTTP, independent adoption metric, and regulated retention evidence remain open.

Run the real subprocess protocol/PDF tests with:
```sh
python3 -m unittest discover -s ocr/agentic-mcp-parser -p test_mcp_stdio.py -v
```
