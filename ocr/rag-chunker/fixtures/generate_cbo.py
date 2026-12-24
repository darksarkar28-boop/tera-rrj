#!/usr/bin/env python3
"""Reproduce the small CBO Table 3-4 smoke AST from the pinned official PDF."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

SOURCE = "https://www.cbo.gov/system/files/2026-02/61882-Outlook-2026.pdf"
SHA256 = "d5fe81bed08ec4f764ce416d31cc95e128297c72b2e5f16c899d2ae01eeb6b2c"
HEADER = ["Program", "Measure (billions of dollars)"] + [str(y) for y in range(2026, 2037)] + ["Total 2027–2031", "Total 2027–2036"]


def extract(pdf, page, mode):
    return subprocess.check_output(["pdftotext", "-f", str(page), "-l", str(page), mode, str(pdf), "-"]).decode("utf8")


def table(pdf, page):
    text = extract(pdf, page, "-layout")
    start = text.index("Costs for Mandatory Programs")
    # The printed table starts immediately after its year headings.
    section = text[start:].split("2026 2027 2028 2029", 1)[1].split("\n", 1)[1]
    section = section.split("Continued", 1)[0] if page == 84 else section.split("Data source:", 1)[0]
    group_parts, group, rows = [], None, []
    for raw in section.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = re.fullmatch(r"(Total budget authority|Total outlays|Budget authority|Outlays)\s+(.+)", line)
        if not match:
            group_parts.append(line)
            continue
        if group_parts:
            group = " ".join(group_parts)
            group_parts = []
        measure, values = match.groups()
        if measure.startswith("Total "):
            group = "All listed programs"
            measure = measure.removeprefix("Total ").capitalize()
        numbers = values.split()
        if not group or len(numbers) != 13 or not all(re.fullmatch(r"[0-9,]+|\*", v) for v in numbers):
            raise ValueError("unexpected published table row")
        rows.append([group, measure, *numbers])
    if len(rows) != (16 if page == 84 else 10):
        raise ValueError(f"unexpected row count on PDF page {page}")
    return rows


def build(pdf):
    if hashlib.sha256(pdf.read_bytes()).hexdigest() != SHA256:
        raise ValueError("CBO PDF digest mismatch")
    blocks = [{"kind":"heading","id":"chapter3","page":83,"level":1,"text":"CBO budget outlook – spending outlook"}]
    # Neighboring real pages are distractors; entire extracted page is one
    # prose block, not falsely represented as independently parsed tables.
    def body(page):
        return {"kind":"paragraph","id":f"page{page}","page":page,
                "text":" ".join(extract(pdf,page,"-raw").split())}
    blocks.append(body(83))
    for page in (84,85):
        blocks.append({"kind":"heading","id":f"heading{page}","page":page,"level":2,
                       "text":"Table 3-4: Costs for mandatory programs continuing beyond expiration"})
        blocks.append({"kind":"table","id":f"table{page}","page":page,"header":HEADER,"rows":table(pdf,page)})
    blocks.append({"kind":"heading","id":"following","page":86,"level":2,"text":"Spending outlook continued"})
    blocks.append(body(86))
    labels = [
        ("snap-2029","What were projected 2029 Supplemental Nutrition Assistance Program outlays?",84,1,5,"95"),
        ("veterans-2036","What was projected veterans compensation and pension COLAs budget authority in 2036?",84,2,12,"77"),
        ("tanf-decade","What were projected total Temporary Assistance for Needy Families outlays for 2027–2036?",84,5,14,"172"),
        ("chip-2030","What were projected Children's Health Insurance Program outlays in 2030?",84,7,6,"15"),
        ("rehab-five","What were projected rehabilitation services outlays total in 2027–2031?",84,11,13,"19"),
        ("ground-unlimited","For ground transportation programs not subject to annual obligation limitations, what is total budget authority in 2027–2036?",84,14,14,"6"),
        ("family-marker","What marker does the table show for 2036 Promoting Safe and Stable Families Program outlays?",85,1,12,"*"),
        ("flood-2027","What are the 2027 National Flood Insurance Program outlays?",85,3,3,"1"),
        ("ground-limited","For ground transportation programs controlled by obligation limitations, what is total budget authority in 2027–2036?",85,4,14,"793"),
        ("air-2029","What is air transportation programs controlled by obligation limitations budget authority in 2029?",85,6,5,"4"),
        ("total-decade","What were the projected total outlays for 2027–2036 across the programs in Table 3-4?",85,9,14,"1,775"),
        ("total-authority-2036","What is the total budget authority for all listed programs in 2036?",85,8,12,"326"),
    ]
    doc = {"tenant_id":"benchmark","document_id":"cbo-2026","revision":SHA256,
           "acl_tags":["public-fixture:cbo"],"max_chunk_tokens":500,"blocks":blocks}
    tables = {b["id"]:b["rows"] for b in blocks if b["kind"]=="table"}
    queries = []
    for name, text, page, row, col, expected in labels:
        if tables[f"table{page}"][row][col] != expected:
            raise ValueError("source label mismatch: "+name)
        queries.append({"id":name,"text":text,"tenant_id":"benchmark","allowed_acl_tags":["public-fixture:cbo"],
                        "document_id":"cbo-2026","table_id":f"table{page}","row_index":row,
                        "column_index":col,"expected_value":expected})
    return {"documents":[doc],"queries":queries}


if __name__=="__main__":
    print(json.dumps(build(Path(sys.argv[1])),ensure_ascii=False,indent=2))
