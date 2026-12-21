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


def request(base, path, key, *, job=None):
    headers = {"X-API-Key": key}
    data = None
    if job is not None:
        headers.update({"Content-Type": "application/json", "Idempotency-Key": job})
        data = json.dumps({"id": job, "payload": {}}).encode()
    try:
        with urlopen(Request(base + path, data=data, headers=headers), timeout=8) as response:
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("primary")
    parser.add_argument("replica")
    parser.add_argument("phase", choices=("unissued", "active", "revoked"))
    args = parser.parse_args()
    exercise(args.primary, args.replica, os.environ["REPLICA_SMOKE_API_KEY"], args.phase)
    print(f"Replica smoke passed: {args.phase}")


if __name__ == "__main__":
    main()
