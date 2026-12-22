#!/usr/bin/env python3
"""Independent code-point character error rate on labeled local OCR samples."""
import json
import sys
import unicodedata

MAX_BYTES = 512 * 1024
MAX_CHARS = 4096
MAX_WORK = 16_000_000


def canonical(text):
    if not isinstance(text, str):
        raise ValueError("expected text")
    # Do not remove diacritics, case, or internal separators. Only normalize
    # canonical Unicode composition and whitespace runs for OCR line layout.
    normalized = " ".join(unicodedata.normalize("NFC", text).split())
    if len(normalized) > MAX_CHARS:
        raise ValueError("text exceeds CER limit")
    return normalized


def edit_distance(reference, prediction):
    previous = list(range(len(prediction) + 1))
    for i, a in enumerate(reference, 1):
        row = [i]
        for j, b in enumerate(prediction, 1):
            row.append(min(row[-1] + 1, previous[j] + 1, previous[j - 1] + (a != b)))
        previous = row
    return previous[-1]


def evaluate(samples):
    if not isinstance(samples, list) or not 1 <= len(samples) <= 1024:
        raise ValueError("invalid sample count")
    ids = set()
    result = []
    budget = MAX_WORK
    for sample in samples:
        if not isinstance(sample, dict) or set(sample) != {"id", "reference", "prediction"}:
            raise ValueError("invalid labeled sample")
        ident = sample["id"]
        if not isinstance(ident, str) or not ident or len(ident) > 128 or ident in ids:
            raise ValueError("invalid or duplicate sample ID")
        ids.add(ident)
        ref, pred = canonical(sample["reference"]), canonical(sample["prediction"])
        if not ref:
            raise ValueError("empty gold reference")
        budget -= (len(ref) + 1) * (len(pred) + 1)
        if budget < 0:
            raise ValueError("CER computation budget exceeded")
        errors = edit_distance(ref, pred)
        result.append({"id": ident, "errors": errors, "reference_chars": len(ref),
                       "cer_percent": 100 * errors / len(ref)})
    total_errors = sum(r["errors"] for r in result)
    total_chars = sum(r["reference_chars"] for r in result)
    return {"metric": "NFC codepoint CER; whitespace collapsed", "count": len(result),
            "errors": total_errors, "reference_chars": total_chars,
            "cer_percent": 100 * total_errors / total_chars, "samples": result}


def main():
    try:
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("benchmark input too large")
        result = evaluate(json.loads(data))
    except (ValueError, TypeError, RecursionError):
        print("Invalid or oversized CER benchmark.", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
