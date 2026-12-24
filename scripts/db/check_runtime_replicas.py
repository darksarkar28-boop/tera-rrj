"""Smoke shared admission and key visibility across two disposable runtime replicas."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from threading import Barrier
from urllib.error import HTTPError
from urllib.request import Request, urlopen

STATE = "/api/v1/features/smoke/state"
USAGE = "/api/v1/usage"


def request(base, path, key, *, job=None, payload=None, method="GET", tenant=None):
    headers = {"X-API-Key": key}
    data = None
    if tenant is not None:
        headers["X-Tenant-ID"] = tenant
    if job is not None:
        headers["Idempotency-Key"] = job
        payload = {"id": job, "payload": {} if payload is None else payload}
        method = "POST"
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode()
    try:
        with urlopen(Request(base + path, data=data, headers=headers, method=method), timeout=8) as response:
            return response.status, response.read()
    except HTTPError as response:
        with response:
            return response.code, response.read()


def exercise(primary, replica, key, phase):
    urls = (primary, replica)
    if primary == replica:
        raise AssertionError("The test requires two distinct runtime endpoints")
    if phase != "active":
        assert [request(url, USAGE, key)[0] for url in urls] == [401, 401]
        return

    assert [request(url, USAGE, key)[0] for url in urls] == [200, 200]
    gate = Barrier(2, timeout=5)

    def try_job(index):
        gate.wait()
        return request(urls[index], STATE, key, job=f"race-{index}")[0]

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(try_job, range(2)))
    assert sorted(outcomes) == [201, 429], outcomes
    winner = outcomes.index(201)
    loser = 1 - winner
    assert request(urls[loser], STATE, key, job=f"race-{winner}")[0] == 200
    assert request(urls[winner], f"{STATE}/race-{loser}", key)[0] == 404
    for url in urls:
        code, payload = request(url, USAGE, key)
        assert code == 200 and json.loads(payload) == {"units": 1}


def exercise_isolation(primary, replica, key_a, key_b):
    assert primary != replica
    record = "shared-id"
    item = f"{STATE}/{record}"

    def call(base, path, key, status, **kwargs):
        code, payload = request(base, path, key, **kwargs)
        assert code == status, (path, kwargs.get("method", "GET"), code, status)
        return json.loads(payload) if payload else None

    def check_state(base, key, tenant, marker, version):
        result = call(base, item, key, 200)
        assert (result["tenant_id"], result["id"], result["version"]) == (tenant, record, version)
        assert json.loads(result["payload_json"]) == {"marker": marker}

    call(primary, STATE, key_a, 201, job=record, payload={"marker": "a"})
    call(replica, item, key_b, 404)
    call(replica, item, key_b, 404, method="PUT", payload={"version": 1, "payload": {"marker": "wrong"}})
    call(replica, f"{item}?version=1", key_b, 404, method="DELETE")
    call(replica, item, key_b, 403, tenant="isolated-a")
    assert call(replica, USAGE, key_b, 200) == {"units": 0}

    call(replica, STATE, key_b, 201, job=record, payload={"marker": "b"})
    call(primary, STATE, key_b, 200, job=record, payload={"marker": "b"})
    call(replica, STATE, key_a, 200, job=record, payload={"marker": "a"})
    call(primary, item, key_b, 200, method="PUT", payload={"version": 1, "payload": {"marker": "b2"}})
    check_state(replica, key_a, "isolated-a", "a", 1)
    check_state(replica, key_b, "isolated-b", "b2", 2)

    assert call(replica, item, key_b, 400, method="DELETE") == {"code": "INVALID_VERSION"}
    assert call(replica, f"{item}?version=1", key_b, 409, method="DELETE") == {"code": "VERSION_CONFLICT"}
    check_state(primary, key_b, "isolated-b", "b2", 2)
    call(primary, f"{item}?version=2", key_b, 204, method="DELETE")
    for base in (primary, replica):
        call(base, item, key_b, 404)
        check_state(base, key_a, "isolated-a", "a", 1)
        for key in (key_a, key_b):
            assert call(base, USAGE, key, 200) == {"units": 1}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("primary")
    parser.add_argument("replica")
    parser.add_argument("phase", choices=("unissued", "active", "revoked", "isolation"))
    args = parser.parse_args()
    if args.phase == "isolation":
        exercise_isolation(args.primary, args.replica, os.environ["ISOLATION_A_KEY"], os.environ["ISOLATION_B_KEY"])
    else:
        exercise(args.primary, args.replica, os.environ["REPLICA_SMOKE_API_KEY"], args.phase)
    print(f"Replica smoke passed: {args.phase}")


if __name__ == "__main__":
    main()
