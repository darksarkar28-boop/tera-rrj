"""Real 300-page synthetic PDF entry-point smoke; no representative accuracy claim."""
import json
import subprocess
import sys
import time
from pathlib import Path

from test_packet_pdf import boundary_f1, pdf

pages = [["BANK STATEMENT", f"Page {n} of 3"] for _ in range(100) for n in range(1, 4)]
started = time.monotonic()
result = subprocess.run(
    [sys.executable, str(Path(__file__).resolve().with_name("packet_pdf.py"))],
    input=pdf(pages), capture_output=True, check=True, timeout=630,
)
report = json.loads(result.stdout)
expected = [(i, i + 2) for i in range(1, 301, 3)]
actual = [(r["start_page"], r["end_page"]) for r in report["split_indices"]]
assert report["page_count"] == 300
assert actual == expected
assert report["sequence_consistent"] and not report["automatic_split_authorized"]
assert all(row["doc_type_tag"] == "bank_statement" for row in report["split_indices"])
assert boundary_f1(report, set(range(4, 301, 3))) == 1.0
print(f"300 rasterized synthetic pages; 100 same-type documents; 99 labeled boundaries; "
      f"F1=1.0; elapsed={time.monotonic()-started:.2f}s (not representative corpus performance)")
