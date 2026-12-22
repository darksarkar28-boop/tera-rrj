#!/usr/bin/env python3
"""Offline, evidence-driven structured extraction for a strict JSON Schema subset."""
import argparse
from decimal import Decimal
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata

from jsonschema import Draft202012Validator

MAX_CONFIG = 64 * 1024
MAX_DOCUMENT = 1024 * 1024
MAX_FIELDS = 64
MAX_LINES = 2048
MAX_LINE = 4096
DRAFT = "https://json-schema.org/draft/2020-12/schema"
KEY = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
SCALARS = {"string", "integer", "number", "boolean"}
FIELD_KEYS = {"type", "enum", "minLength", "maxLength", "minimum", "maximum"}
ROOT_KEYS = {"$schema", "type", "properties", "required", "additionalProperties"}
# Conservative extra guard against obvious identifiers in approved fields.
# Not a general DLP classifier; operator release policy is mandatory.
SENSITIVE = (
    re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+"),
    re.compile(r"(?<!\d)\d{3}[- ]\d{2}[- ]\d{4}(?!\d)"),
    re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
    re.compile(r"(?<!\d)\+?(?:\d{1,3}[- .])?\(?\d{3}\)?[- .]\d{3}[- .]\d{4}(?!\d)"),
)


def strict_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def finite(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("non-finite number")
        return number

    def invalid(_value):
        raise ValueError("invalid JSON constant")

    return json.loads(data.decode("utf-8"), object_pairs_hook=pairs,
                      parse_float=finite, parse_constant=invalid)


def config_file(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_CONFIG:
            raise ValueError("invalid operator config file")
        data = stream.read(MAX_CONFIG + 1)
    if len(data) != info.st_size:
        raise ValueError("operator config changed")
    return strict_json(data)


def normal_label(value):
    return " ".join(unicodedata.normalize("NFC", value).casefold().split())


def compile_plan(schema, policy):
    """Reject unknown validation keywords, refs, nested structures and open keys."""
    if (not isinstance(schema, dict) or set(schema) - ROOT_KEYS
            or schema.get("$schema", DRAFT) != DRAFT or schema.get("type") != "object"
            or schema.get("additionalProperties") is not False):
        raise ValueError("closed flat Draft 2020-12 object required")
    props = schema.get("properties")
    if not isinstance(props, dict) or not 1 <= len(props) <= MAX_FIELDS:
        raise ValueError("unsupported property count")
    required = schema.get("required", [])
    if (not isinstance(required, list) or any(not isinstance(x, str) for x in required)
            or len(set(required)) != len(required) or not set(required) <= set(props)):
        raise ValueError("invalid required properties")
    if not isinstance(policy, dict) or set(policy) != {"fields"} or not isinstance(policy["fields"], dict):
        raise ValueError("explicit operator field policy required")
    if set(policy["fields"]) != set(props):
        raise ValueError("policy must classify every field")
    Draft202012Validator.check_schema(schema)
    fields = {}
    aliases = {}
    for name, spec in props.items():
        if not KEY.fullmatch(name) or not isinstance(spec, dict) or set(spec) - FIELD_KEYS:
            raise ValueError("unsupported field schema")
        types = spec.get("type")
        if isinstance(types, str):
            types = [types]
        if (not isinstance(types, list) or not all(isinstance(t, str) for t in types)
                or len(set(types)) != len(types) or len(types) not in (1,2)
                or len(set(types) & SCALARS) != 1 or not set(types) <= SCALARS | {"null"}):
            raise ValueError("one scalar type, optionally nullable, required")
        kind = next(t for t in types if t != "null")
        if (set(spec) & {"minimum", "maximum"} and kind not in ("integer", "number")
                or set(spec) & {"minLength", "maxLength"} and kind != "string"):
            raise ValueError("inapplicable field constraints")
        if any(spec[k] > MAX_LINE for k in ("minLength", "maxLength") if k in spec):
            raise ValueError("field length limit exceeded")
        if ("minimum" in spec and "maximum" in spec and spec["minimum"] > spec["maximum"]
                or "minLength" in spec and "maxLength" in spec and spec["minLength"] > spec["maxLength"]):
            raise ValueError("contradictory field bounds")
        if "enum" in spec and (len(spec["enum"]) > 32
                or any(isinstance(v, (dict, list)) for v in spec["enum"])):
            raise ValueError("unsupported enum")
        rule = policy["fields"][name]
        if (not isinstance(rule, dict) or set(rule) != {"release", "labels"}
                or type(rule["release"]) is not bool or not isinstance(rule["labels"], list)
                or not 1 <= len(rule["labels"]) <= 8):
            raise ValueError("invalid field policy")
        validator = Draft202012Validator(spec)
        nullable = validator.is_valid(None)
        if not rule["release"] and name in required and not nullable:
            raise ValueError("masked required field must permit null")
        for label in rule["labels"]:
            if (not isinstance(label, str) or not 1 <= len(label) <= 120
                    or ":" in label or not label.isprintable() or not normal_label(label)):
                raise ValueError("invalid field alias")
            key = normal_label(label)
            if key in aliases:
                raise ValueError("ambiguous or duplicate labels")
            aliases[key] = name
        fields[name] = (kind, validator, nullable, rule["release"])
    return fields, aliases, set(required)


def convert(raw, kind):
    if not raw or len(raw) > MAX_LINE or not raw.isprintable():
        raise ValueError("unsupported value")
    if kind == "string":
        return raw
    if kind == "boolean":
        if raw.casefold() in ("true", "false"):
            return raw.casefold() == "true"
        raise ValueError("unsupported boolean")
    if kind == "integer":
        if not re.fullmatch(r"-?(?:0|[1-9][0-9]{0,14})", raw):
            raise ValueError("unsupported integer")
        return int(raw)
    if not re.fullmatch(r"-?(?:0|[1-9][0-9]{0,11})(?:\.[0-9]{1,6})?", raw):
        raise ValueError("unsupported number")
    value = float(raw)
    if Decimal(str(value)) != Decimal(raw):
        raise ValueError("lossy numeric conversion")
    return value


def extract(schema, policy, document):
    fields, aliases, required = compile_plan(schema, policy)
    if (not isinstance(document, dict) or set(document) != {"lines"}
            or not isinstance(document["lines"], list) or not 1 <= len(document["lines"]) <= MAX_LINES):
        raise ValueError("invalid OCR line input")
    candidates = {field: [] for field in fields}
    previous_page = 0
    total = 0
    for i, line in enumerate(document["lines"]):
        if (not isinstance(line, dict) or set(line) != {"page", "text"}
                or type(line["page"]) is not int or not previous_page <= line["page"] <= 10000
                or line["page"] < 1 or not isinstance(line["text"], str)
                or len(line["text"]) > MAX_LINE):
            raise ValueError("invalid OCR line")
        previous_page = line["page"]
        total += len(line["text"].encode("utf-8"))
        if total > MAX_DOCUMENT:
            raise ValueError("document text limit exceeded")
        key, separator, raw = line["text"].partition(":")
        name = aliases.get(normal_label(key)) if separator else None
        if name and fields[name][3]:
            candidates[name].append((raw.strip(), line["page"], i+1))
    output, details = {}, {}
    for name, (kind, validator, nullable, release) in fields.items():
        status, value, evidence = "missing", None, []
        if not release:
            status = "policy_masked"
        elif candidates[name]:
            parsed = []
            if any(any(regex.search(unicodedata.normalize("NFKC", raw)) for regex in SENSITIVE)
                   for raw, _, _ in candidates[name]):
                status = "sensitive_pattern_review"
            else:
                for raw, page, ordinal in candidates[name]:
                    try:
                        candidate = convert(raw, kind)
                    except ValueError:
                        break
                    if not validator.is_valid(candidate):
                        break
                    parsed.append((candidate, page, ordinal))
                if len(parsed) != len(candidates[name]):
                    status = "invalid_value_review"
                elif len({json.dumps(x[0], ensure_ascii=False) for x in parsed}) != 1:
                    status = "conflicting_evidence_review"
                else:
                    status = "exact_label_match"
                    value = parsed[0][0]
                    evidence = [{"page":page,"line_ordinal":ordinal} for _,page,ordinal in parsed]
        if status == "exact_label_match":
            output[name] = value
        elif nullable:
            output[name] = None
        elif name in required:
            raise ValueError("unresolved required non-null field")
        details[name] = {"status":status, "confidence":0.9 if status=="exact_label_match" else 0.0,
                         "review_required":status not in ("exact_label_match","policy_masked"),
                         "evidence":evidence}
    # Validate the actual serialized JSON, not a caller's schema_valid assertion.
    serialized = json.dumps(output, ensure_ascii=False, allow_nan=False, sort_keys=True)
    instance = strict_json(serialized.encode("utf-8"))
    Draft202012Validator(schema).validate(instance)
    return {"engine":"deterministic_label_schema_cpu", "schema_valid":True,
            "schema_sha256":hashlib.sha256(json.dumps(schema,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
            "data":instance,"fields":details, "confidence_kind":"heuristic_not_calibrated"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema",type=Path,required=True)
    parser.add_argument("--policy",type=Path,required=True)
    args = parser.parse_args()
    try:
        schema, policy = config_file(args.schema),config_file(args.policy)
        data = sys.stdin.buffer.read(MAX_DOCUMENT+1)
        if len(data)>MAX_DOCUMENT:
            raise ValueError("document JSON limit exceeded")
        result = extract(schema,policy,strict_json(data))
        print(json.dumps(result,ensure_ascii=False,allow_nan=False,sort_keys=True))
        return 0
    except Exception:
        # Never emit raw OCR, validators' instance-bearing error messages or
        # partial JSON when a required field cannot be produced safely.
        print("Local structured extraction failed validation or requires review.",file=sys.stderr)
        return 1


if __name__=="__main__":
    sys.exit(main())
