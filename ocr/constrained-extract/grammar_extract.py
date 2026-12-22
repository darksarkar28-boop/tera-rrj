#!/usr/bin/env python3
"""Opt-in private local Qwen/llama.cpp grammar decoding of release-approved evidence."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import subprocess
import sys
import tempfile

from jsonschema import Draft202012Validator
from extract_schema import config_file, extract, strict_json, MAX_DOCUMENT

MODEL_SHA256 = "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db"
MODEL_SIZE = 491400032
MAX_PAYLOAD = 8192
MAX_REPLY = 65536
TOKENS = 512


def wire_json(value):
    # Escape markup delimiters, including literal model chat-control tokens.
    return json.dumps(value, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).replace("<", r"\u003c").replace(">", r"\u003e")


def prepare(schema, policy, document):
    verified = extract(schema, policy, document)
    properties, evidence = {}, []
    for key, value in verified["data"].items():
        if value is None:
            properties[key] = {"const": None}
        else:
            # Let the decoder choose the value, not merely emit an enum
            # containing the answer. Independent grounding rejects inventions.
            spec = schema["properties"][key]
            kind = spec["type"]
            properties[key] = {"type": next(t for t in kind if t != "null")
                               if isinstance(kind, list) else kind}
            evidence.append({"field": key, "observed": value})
    grammar_schema = {"type": "object", "properties": properties,
                      "required": list(properties), "additionalProperties": False}
    prompt = (
        "<|im_start|>system\nConvert the approved field evidence into one JSON object. "
        "Copy each observed value exactly, preserving JSON types. Set required fields "
        "without evidence to null. Do not invent or interpret values. Return only JSON."
        "<|im_end|>\n<|im_start|>user\n"
        + wire_json({"required_keys": list(properties), "approved_evidence": evidence})
        + "<|im_end|>\n<|im_start|>assistant\n"
    )
    payload = {"prompt": prompt, "json_schema": grammar_schema}
    if len(wire_json(payload).encode()) > MAX_PAYLOAD:
        raise ValueError("model input limit exceeded")
    return verified, payload


def validate_response(schema, verified, response):
    marker = b" [end of text]"
    if len(response) > MAX_REPLY or not response.rstrip().endswith(marker):
        raise ValueError("incomplete model generation")
    encoded = response.rstrip()[:-len(marker)]
    value = strict_json(encoded)
    Draft202012Validator(schema).validate(value)
    # Python's ordinary equality conflates bool and int. Canonical JSON
    # preserves types, and prevents extra, omitted and hallucinated fields.
    if (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False)
            != json.dumps(verified["data"], sort_keys=True, ensure_ascii=True, allow_nan=False)):
        raise ValueError("unverified model value; review required")
    return {**verified, "data": value, "engine": "llama_cpp_qwen2_5_0_5b_gbnf",
            "model_sha256": MODEL_SHA256, "generation_bytes": len(encoded)}


def anonymous(name, data=b""):
    stream = os.fdopen(os.memfd_create(name, os.MFD_CLOEXEC), "w+b")
    stream.write(data)
    stream.seek(0)
    return stream


def limits():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_REPLY, MAX_REPLY))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def decode(binary, model, payload):
    """One local subprocess per request; operator-provisioned trusted artifacts."""
    binary = Path(binary).resolve(strict=True)
    if not binary.is_file() or binary.name != "llama-completion":
        raise ValueError("invalid decoder binary")
    with os.fdopen(os.open(model, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_size != MODEL_SIZE
                or hashlib.file_digest(stream, "sha256").hexdigest() != MODEL_SHA256):
            raise ValueError("unverified model artifact")
        # Verified descriptor, not a second pathname lookup. The operator
        # must protect its underlying inode and runtime directory from writers.
        with (tempfile.TemporaryDirectory(prefix="f47-") as directory,
              anonymous("f47-prompt", payload["prompt"].encode()) as prompt,
              anonymous("f47-schema", wire_json(payload["json_schema"]).encode()) as grammar,
              anonymous("f47-response") as output):
            args = [str(binary), "-m", f"/proc/self/fd/{stream.fileno()}",
                    "--threads", "2", "--ctx-size", "4096", "--n-gpu-layers", "0",
                    "--fit", "off", "--no-context-shift", "--no-display-prompt",
                    "--no-conversation", "--simple-io", "--color", "off", "--no-escape",
                    "--temp", "0", "--seed", "7", "-n", str(TOKENS),
                    "--json-schema-file", f"/proc/self/fd/{grammar.fileno()}",
                    "--binary-file", f"/proc/self/fd/{prompt.fileno()}"]
            # Prompt/schema/output exist only in anonymous descriptors; never
            # put document data in argv, environment, named file or logs.
            subprocess.run(args, stdin=subprocess.DEVNULL, stdout=output,
                           stderr=subprocess.DEVNULL, check=True, timeout=90,
                           preexec_fn=limits, pass_fds=(stream.fileno(), prompt.fileno(),
                                                       grammar.fileno()),
                           env={"PATH": "/usr/bin:/bin", "LD_LIBRARY_PATH": str(binary.parent),
                                "HOME": directory, "TMPDIR": directory})
            output.seek(0)
            return output.read(MAX_REPLY + 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("schema", "policy", "binary", "model"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    try:
        schema, policy = config_file(args.schema), config_file(args.policy)
        raw = sys.stdin.buffer.read(MAX_DOCUMENT + 1)
        if len(raw) > MAX_DOCUMENT:
            raise ValueError("document input limit exceeded")
        verified, payload = prepare(schema, policy, strict_json(raw))
        result = validate_response(schema, verified, decode(args.binary, args.model, payload))
        print(json.dumps(result, ensure_ascii=False, allow_nan=False, sort_keys=True))
        return 0
    except Exception:
        # No prompts, raw OCR, model responses or instance-bearing errors.
        print("Local grammar extraction failed validation or requires review.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
