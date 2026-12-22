#!/usr/bin/env python3
"""Offline plain-cell TEDS evaluation for the table rebuilder's canonical HTML.

Metric: Zhong, ShafieiBavani and Yepes (2020), arXiv:1911.10683.
Normalization and cost conventions follow the PubTabNet reference metric for
plain-text cells. Header cells (th) are normalized to td; rich inline HTML is
not supported by this deliberately restricted evaluator.
"""
import argparse
from dataclasses import dataclass, field
import json
import re
import sys
import xml.etree.ElementTree as ET

from apted import APTED, Config

MAX_INPUT_BYTES = 2 * 1024 * 1024
MAX_HTML_BYTES = 64 * 1024
MAX_NODES = 256
MAX_CELL_CHARS = 512
MAX_TABLE_CHARS = 4096
MAX_SAMPLES = 32
MAX_CORPUS_NODE_PAIRS = 256_000
MAX_CORPUS_CHAR_PAIRS = 16_000_000

CHILDREN = {
    "table": {"thead", "tbody", "tfoot"},
    "thead": {"tr"},
    "tbody": {"tr"},
    "tfoot": {"tr"},
    "tr": {"td", "th"},
    "td": set(),
    "th": set(),
}


@dataclass
class Node:
    tag: str
    rowspan: int = 1
    colspan: int = 1
    text: str = ""
    children: list = field(default_factory=list)


def parse_table(html):
    if (not isinstance(html, str) or not html.strip()
            or len(html.encode("utf-8")) > MAX_HTML_BYTES or "<!" in html or "<?" in html):
        raise ValueError("unsupported table HTML")
    root = ET.fromstring(html)
    if root.tag != "table":
        raise ValueError("expected one table fragment")
    count = 0
    characters = 0
    cells = 0

    def convert(element):
        nonlocal count, characters, cells
        count += 1
        if count > MAX_NODES or element.tag not in CHILDREN:
            raise ValueError("unsupported table tree")
        if any(child.tag not in CHILDREN[element.tag] for child in element):
            raise ValueError("invalid table hierarchy")
        if element.tail and element.tail.strip():
            raise ValueError("unexpected text outside a cell")
        cell = element.tag in ("td", "th")
        if cell:
            cells += 1
            if set(element.attrib) - {"rowspan", "colspan"}:
                raise ValueError("unsupported cell attributes")

            def span(name):
                raw = element.attrib.get(name, "1")
                if not re.fullmatch(r"[1-9][0-9]{0,2}", raw) or int(raw) > 500:
                    raise ValueError("invalid table span")
                return int(raw)

            text = element.text or ""
            characters += len(text)
            if len(text) > MAX_CELL_CHARS or characters > MAX_TABLE_CHARS:
                raise ValueError("table character budget exceeded")
            return Node("td", span("rowspan"), span("colspan"), text)
        if element.attrib or (element.text and element.text.strip()):
            raise ValueError("unsupported container attributes or text")
        return Node(element.tag, children=[convert(child) for child in element])

    tree = convert(root)
    if not cells:
        raise ValueError("expected at least one table cell")
    return tree, count - 1, characters


def edit_chars(left, right):
    """Unit-cost string Levenshtein distance using one rolling row."""
    if len(left) > len(right):
        left, right = right, left
    previous = list(range(len(left) + 1))
    for j, b in enumerate(right, start=1):
        row = [j]
        for i, a in enumerate(left, start=1):
            row.append(min(row[-1] + 1, previous[i] + 1, previous[i - 1] + (a != b)))
        previous = row
    return previous[-1]


class Costs(Config):
    valuecls = float

    def __init__(self, structure_only):
        self.structure_only = structure_only
        self.memo = {}

    def rename(self, a, b):
        if (a.tag, a.rowspan, a.colspan) != (b.tag, b.rowspan, b.colspan):
            return 1.0
        if self.structure_only or a.tag != "td" or a.text == b.text:
            return 0.0
        key = (a.text, b.text)
        if key not in self.memo:
            self.memo[key] = edit_chars(*key) / max(map(len, key))
        return self.memo[key]


def evaluate(samples, structure_only=False):
    if not isinstance(samples, list) or not 1 <= len(samples) <= MAX_SAMPLES:
        raise ValueError("invalid benchmark sample count")
    results = []
    identifiers = set()
    node_pairs = character_pairs = 0
    for sample in samples:
        if not isinstance(sample, dict) or not {"id", "reference"} <= set(sample) <= {"id", "reference", "prediction"}:
            raise ValueError("invalid benchmark sample")
        identifier = sample["id"]
        if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", identifier) or identifier in identifiers:
            raise ValueError("invalid or duplicate sample id")
        identifiers.add(identifier)
        gold, gold_nodes, gold_chars = parse_table(sample["reference"])
        try:
            pred, pred_nodes, pred_chars = parse_table(sample.get("prediction"))
        except (ValueError, ET.ParseError):
            results.append({"id": identifier, "score": 0.0, "prediction_valid": False})
            continue
        node_pairs += (gold_nodes + 1) * (pred_nodes + 1)
        if not structure_only:
            character_pairs += gold_chars * pred_chars
        if node_pairs > MAX_CORPUS_NODE_PAIRS or character_pairs > MAX_CORPUS_CHAR_PAIRS:
            raise ValueError("comparison budget exceeded; split benchmark into smaller batches")
        distance = APTED(pred, gold, Costs(structure_only)).compute_edit_distance()
        # The reference implementation normalizes by descendants of the table
        # element; the table root is not included in the size denominator.
        score = 1.0 - float(distance) / max(gold_nodes, pred_nodes)
        results.append({"id": identifier, "score": score, "prediction_valid": True})
    return {"metric": "plain-cell TEDS-S" if structure_only else "plain-cell TEDS",
            "count": len(results), "mean": sum(row["score"] for row in results) / len(results),
            "samples": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--structure-only", action="store_true")
    args = parser.parse_args()
    try:
        data = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if len(data) > MAX_INPUT_BYTES:
            raise ValueError("benchmark input limit exceeded")
        request = json.loads(data)
        if not isinstance(request, dict) or set(request) != {"samples"}:
            raise ValueError("expected benchmark sample collection")
        result = evaluate(request["samples"], args.structure_only)
    except (ValueError, ET.ParseError, RecursionError, UnicodeError):
        print("Invalid or unsupported bounded benchmark input.", file=sys.stderr)
        return 1
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
