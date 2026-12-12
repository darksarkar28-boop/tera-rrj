"""Functional CLI edge checks. Run with `uv run --with pypdf python tests/validate_cli_edges.py`.

Uses generated fixtures in a temporary directory and the real repository sample.
PDFOCR_BIN selects a built executable; inherited loader/language settings are kept.
"""
import json
import os
from pathlib import Path
import subprocess
import time
import tempfile

from pypdf import PdfReader, PdfWriter

root = Path(__file__).resolve().parents[1]
fixture_dir = tempfile.TemporaryDirectory(prefix='pdfocr-edge-')
out = Path(fixture_dir.name)
reader = PdfReader(root / 'integration_tests_data/sample.pdf')

writer = PdfWriter()
writer.add_page(reader.pages[0])
writer.encrypt('fixture-password', algorithm='RC4-128')
with (out / 'encrypted.pdf').open('wb') as stream:
    writer.write(stream)

writer = PdfWriter()
for _ in range(256):
    writer.add_page(reader.pages[0])
with (out / 'large.pdf').open('wb') as stream:
    writer.write(stream)

with (out / 'empty.pdf').open('wb') as stream:
    PdfWriter().write(stream)
(out / 'zero-byte.pdf').write_bytes(b'')
(out / 'corrupt.pdf').write_bytes(b'%PDF-1.7\nthis is deliberately corrupt\n%%EOF\n')

binary = Path(os.environ.get('PDFOCR_BIN', root / 'target/debug/pdfocr'))
env = os.environ.copy()
cases = [
    ('corrupt rejected', 'corrupt.pdf', [], 'reject'),
    ('zero-byte rejected', 'zero-byte.pdf', [], 'reject'),
    ('empty document', 'empty.pdf', [], 'empty'),
    ('encrypted without password rejected', 'encrypted.pdf', [], 'reject'),
    ('encrypted wrong password rejected', 'encrypted.pdf', ['--password', 'wrong'], 'reject'),
    ('encrypted correct password', 'encrypted.pdf', ['--password', 'fixture-password'], 'text'),
    ('256-page document limited to 3 pages', 'large.pdf', ['--max-pages', '3'], 'large'),
]
results = []
for name, fixture, args, kind in cases:
    cmd = [str(binary), 'parse', str(out / fixture), '--no-ocr', '--format', 'json', '-q', *args]
    start = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=90)
    result = dict(name=name, command=' '.join(cmd), exit_code=proc.returncode, seconds=round(time.monotonic()-start, 3))
    if kind == 'reject':
        passed = proc.returncode != 0 and 'panicked at' not in proc.stderr
    elif kind == 'empty':
        # Either a clean error or a coherent zero-page document is valid.
        passed = proc.returncode != 0 and 'panicked at' not in proc.stderr
        if proc.returncode == 0:
            data = json.loads(proc.stdout)
            passed = data['total_pages'] == 0 and data['pages'] == []
    else:
        passed = proc.returncode == 0
        if passed:
            data = json.loads(proc.stdout)
            passed = 'simple PDF file' in data['pages'][0]['text']
            if kind == 'large':
                passed = passed and data['total_pages'] == 256 and len(data['pages']) == 3
                result.update(total_pages=data['total_pages'], returned_pages=len(data['pages']))
    result['result'] = 'PASS' if passed else 'FAIL'
    result['stderr'] = proc.stderr.strip()[:1000]
    results.append(result)
    print(json.dumps(result))

if report_path := os.environ.get('PDFOCR_EDGE_REPORT'):
    Path(report_path).write_text(json.dumps(results, indent=2))
fixture_dir.cleanup()
assert all(r['result'] == 'PASS' for r in results), results
