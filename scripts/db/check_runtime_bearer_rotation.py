"""Rehearse bearer key rotation against two disposable runtime containers."""

import argparse
import base64
import hmac
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

def token(key):
    claims = {"tenant_id": "smoke", "sub": "rotation-smoke", "roles": ["viewer"],
              "exp_ms": time.time_ns() // 1_000_000 + 120_000}
    prefix = f"v2.{key['id']}.{encode(json.dumps(claims).encode())}"
    secret = base64.urlsafe_b64decode(key["secret_b64url"] + "===")
    return f"{prefix}.{encode(hmac.digest(secret, prefix.encode(), 'sha256'))}"

def publish(keyring, active, keys):
    # The directory mount (not a single-file mount) must expose atomic renames.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=keyring.parent,
                                     delete=False) as output:
        json.dump({"active_key_id": active, "keys": keys}, output)
        os.fchmod(output.fileno(), 0o640)
        updated = Path(output.name)
    assert updated.stat().st_gid == keyring.stat().st_gid
    os.replace(updated, keyring)


def request(base, path, headers=None):
    try:
        response = urlopen(Request(base + path, headers=headers or {}), timeout=5)
    except HTTPError as error:
        response = error
    with response:
        return response.status, response.read()


def exercise(urls, primary_ring, replica_ring, api_key):
    if len(set(urls)) != 2 or primary_ring.samefile(replica_ring):
        raise ValueError("Two distinct endpoints and projected files are required")
    original = json.loads(primary_ring.read_text(encoding="utf-8"))["keys"][0]
    replacement = {"id": "replacement", "secret_b64url": secrets.token_urlsafe(48)}
    old_token, new_token = token(original), token(replacement)
    usage = "/api/v1/usage"

    def expect(value, *expected):
        for index, (base, status) in enumerate(zip(urls, expected, strict=True), 1):
            code, body = request(base, usage, {"Authorization": "Bearer " + value})
            assert code == status, (index, code, status)
            if status == 200:
                assert json.loads(body) == {"units": 1}, index

    expect(old_token, 200, 200)
    expect(new_token, 401, 401)
    retiring = dict(original, verify_until_ms=time.time_ns() // 1_000_000 + 60_000)
    publish(primary_ring, replacement["id"], [replacement, retiring])
    expect(new_token, 200, 401)
    expect(old_token, 200, 200)
    publish(replica_ring, replacement["id"], [replacement, retiring])
    expect(new_token, 200, 200)
    expect(old_token, 200, 200)
    publish(primary_ring, replacement["id"], [replacement])
    expect(old_token, 401, 200)
    publish(replica_ring, replacement["id"], [replacement])
    expect(old_token, 401, 401)
    expect(new_token, 200, 200)

    # A partial projection outage must not affect the other replica or API-key auth.
    removed = replica_ring.with_name(".withdrawn-keyring")
    replica_ring.rename(removed)
    try:
        expect(old_token, 401, 401)
        expect(new_token, 200, 401)
        for base in urls:
            assert request(base, "/healthz")[0] == 204
            assert request(base, usage, {"X-API-Key": api_key})[0] == 200
    finally:
        removed.rename(replica_ring)
    expect(old_token, 401, 401)
    expect(new_token, 200, 200)
    print("Both replicas enforced bearer overlap, retirement, fail-closed withdrawal, and recovery.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("primary")
    parser.add_argument("replica")
    args = parser.parse_args()
    exercise(
        (args.primary, args.replica),
        Path(os.environ["SMOKE_KEYRING"]),
        Path(os.environ["SMOKE_REPLICA_KEYRING"]),
        os.environ["SMOKE_API_KEY"],
    )
