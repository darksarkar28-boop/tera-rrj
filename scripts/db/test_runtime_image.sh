#!/usr/bin/env bash
# Disposable deployment test. Never point this at a persistent database.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
suffix=$(openssl rand -hex 8)
network="rrj-net-$suffix"
postgres="rrj-db-$suffix"
runtime="rrj-app-$suffix"
runtime_disabled="rrj-no-console-$suffix"
image="rrj-ci:$suffix"
cleanup() {
    docker rm -fv "$runtime" "$runtime_disabled" "$postgres" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    docker image rm "$image" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=database \
    -addext subjectAltName=DNS:database,DNS:localhost \
    -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1
openssl rand -hex 24 >"$work/password"
password=$(cat "$work/password")
auth=$(openssl rand -hex 24)
printf 'POSTGRES_PASSWORD_FILE=/input/password\n' >"$work/postgres.env"
docker build -f Dockerfile.runtime -t "$image" .
docker network create "$network" >/dev/null
docker run -d --name "$postgres" --network "$network" --network-alias database \
    -p 127.0.0.1::5432 -v "$work:/input:ro" --env-file "$work/postgres.env" \
    --entrypoint bash postgres:17 -ec '
        install -o postgres -g postgres -m 0600 /input/server.key /tmp/server.key
        install -o postgres -g postgres -m 0644 /input/server.crt /tmp/server.crt
        cp /input/password /tmp/postgres-password
        chown postgres:postgres /tmp/postgres-password
        export POSTGRES_PASSWORD_FILE=/tmp/postgres-password
        exec docker-entrypoint.sh postgres -c ssl=on -c ssl_key_file=/tmp/server.key -c ssl_cert_file=/tmp/server.crt
    ' >/dev/null
pg_addr=$(docker port "$postgres" 5432/tcp)
export TERA_RRJ_DATABASE_URL="postgresql://postgres:$password@localhost:${pg_addr##*:}/postgres?sslmode=verify-full"
export PGSSLROOTCERT="$work/server.crt"
export SMOKE_API_KEY="$auth"
export CONSOLE_OPERATOR_KEY="$(openssl rand -hex 24)"
export CONSOLE_VIEWER_KEY="$(openssl rand -hex 24)"
export CONSOLE_OTHER_KEY="$(openssl rand -hex 24)"
export SMOKE_DB_PASSWORD="$(openssl rand -hex 24)"
python - <<'PY'
import hashlib
import os
import time

import psycopg
from psycopg import sql
from scripts.db.migrate_postgres import apply_migrations

for _ in range(60):
    try:
        connection = psycopg.connect(os.environ["TERA_RRJ_DATABASE_URL"], autocommit=True, connect_timeout=2)
        break
    except psycopg.OperationalError:
        time.sleep(1)
else:
    raise RuntimeError("Disposable PostgreSQL did not start with verified TLS")
with connection:
    apply_migrations(connection)
    connection.execute("INSERT INTO tera_rrj.tera_rrj_usage_quotas VALUES ('smoke', 1)")
    connection.execute(
        """INSERT INTO tera_rrj.tera_rrj_auth_api_keys
           (id, tenant_id, actor_id, key_hash_sha256, roles_json, created_at_ms, updated_at_ms)
           VALUES ('smoke-key', 'smoke', 'smoke-operator', %s, '["operator"]', 1, 1)""",
        (hashlib.sha256(os.environ["SMOKE_API_KEY"].encode()).hexdigest(),),
    )
    connection.execute("INSERT INTO tera_rrj.tera_rrj_usage_quotas VALUES ('console', 1)")
    for ident, tenant, role, env in [
        ("console-operator", "console", "operator", "CONSOLE_OPERATOR_KEY"),
        ("console-viewer", "console", "viewer", "CONSOLE_VIEWER_KEY"),
        ("console-other", "other", "operator", "CONSOLE_OTHER_KEY"),
    ]:
        connection.execute(
            """INSERT INTO tera_rrj.tera_rrj_auth_api_keys
               (id, tenant_id, actor_id, key_hash_sha256, roles_json, created_at_ms, updated_at_ms)
               VALUES (%s, %s, %s, %s, %s, 1, 1)""",
            (ident, tenant, ident, hashlib.sha256(os.environ[env].encode()).hexdigest(),
             '["' + role + '"]'),
        )
    connection.execute(sql.SQL("CREATE ROLE smoke_runtime LOGIN PASSWORD {}").format(
        sql.Literal(os.environ["SMOKE_DB_PASSWORD"])))
    connection.execute("GRANT USAGE ON SCHEMA tera_rrj TO smoke_runtime")
    connection.execute("""GRANT SELECT ON tera_rrj.tera_rrj_auth_api_keys,
                       tera_rrj.tera_rrj_auth_sessions, tera_rrj.tera_rrj_usage_quotas TO smoke_runtime""")
    connection.execute("GRANT SELECT, INSERT ON tera_rrj.tera_rrj_usage_ledger TO smoke_runtime")
    connection.execute("GRANT SELECT, INSERT, UPDATE ON tera_rrj.tera_rrj_feature_state TO smoke_runtime")
PY
# Match the non-root runtime group without making the key globally readable.
mkdir "$work/keyring"
python - "$work/keyring/keyring.json" <<'PY'
import json
import secrets
import sys
with open(sys.argv[1], "w") as keyring:
    json.dump({"active_key_id": "primary", "keys": [
        {"id": "primary", "secret_b64url": secrets.token_urlsafe(48)}
    ]}, keyring)
PY
sudo chgrp 10001 "$work/keyring" "$work/keyring/keyring.json"
sudo chmod 2750 "$work/keyring"
chmod 0640 "$work/keyring/keyring.json"
chmod 644 "$work/server.crt"
printf 'TERA_RRJ_DATABASE_URL=postgresql://smoke_runtime:%s@database:5432/postgres\nTERA_RRJ_BEARER_KEYRING_FILE=/keys/keyring.json\nTERA_RRJ_ENABLED_FEATURES=smoke\nTERA_RRJ_ENABLE_CONSOLE=1\nSSL_CERT_FILE=/tls/ca.crt\n' \
    "$SMOKE_DB_PASSWORD" >"$work/runtime.env"
docker run -d --name "$runtime" --network "$network" -p 127.0.0.1::8080 \
    --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    -v "$work/server.crt:/tls/ca.crt:ro" -v "$work/keyring:/keys:ro" \
    --env-file "$work/runtime.env" "$image" >/dev/null
export SMOKE_HTTP="http://$(docker port "$runtime" 8080/tcp)"
export SMOKE_KEYRING="$work/keyring/keyring.json"
python - <<'PY'
import base64
import hmac
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
import urllib.error
import urllib.request

def request(method, path, body=None, *, auth=True, bearer=None, idem=""):
    headers = {"Content-Type": "application/json", "Idempotency-Key": idem}
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
    elif auth:
        headers["X-API-Key"] = os.environ["SMOKE_API_KEY"]
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(os.environ["SMOKE_HTTP"] + path, data, headers, method=method)
    try:
        result = urllib.request.urlopen(req, timeout=3)
    except urllib.error.HTTPError as error:
        result = error
    with result:
        return result.status, result.read()

for _ in range(60):
    try:
        if request("GET", "/healthz", auth=False)[0] == 204:
            break
    except (urllib.error.URLError, TimeoutError, ConnectionError):
        pass
    time.sleep(1)
else:
    raise RuntimeError("Runtime container did not become healthy")
route = "/api/v1/features/smoke/state"
assert request("GET", "/readyz", auth=False)[0] == 204
assert request("GET", "/api/v1/usage", auth=False)[0] == 401
assert request("POST", route, {"id": "one", "payload": {}}, idem="one")[0] == 201
assert request("POST", route, {"id": "one", "payload": {}}, idem="one")[0] == 200
assert request("POST", route, {"id": "two", "payload": {}}, idem="two")[0] == 429
assert request("GET", route + "/two")[0] == 404
assert json.loads(request("GET", "/api/v1/usage")[1]) == {"units": 1}
keyring = Path(os.environ["SMOKE_KEYRING"])
original = json.loads(keyring.read_text(encoding="utf-8"))["keys"][0]
replacement = {"id": "replacement", "secret_b64url": secrets.token_urlsafe(48)}

def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

def token(key):
    claims = {"tenant_id": "smoke", "sub": "rotation-smoke", "roles": ["viewer"],
              "exp_ms": time.time_ns() // 1_000_000 + 120_000}
    prefix = f"v2.{key['id']}.{encode(json.dumps(claims).encode())}"
    secret = base64.urlsafe_b64decode(key["secret_b64url"] + "===")
    return f"{prefix}.{encode(hmac.digest(secret, prefix.encode(), 'sha256'))}"

def publish(active, keys):
    # The directory mount (not a single-file mount) must expose atomic renames.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=keyring.parent,
                                     delete=False) as output:
        json.dump({"active_key_id": active, "keys": keys}, output)
        os.fchmod(output.fileno(), 0o640)
        updated = Path(output.name)
    assert updated.stat().st_gid == keyring.stat().st_gid
    os.replace(updated, keyring)

old_token, new_token = token(original), token(replacement)
usage = "/api/v1/usage"
assert request("GET", usage, bearer=old_token)[0] == 200
assert request("GET", usage, bearer=new_token)[0] == 401
retiring = dict(original, verify_until_ms=time.time_ns() // 1_000_000 + 60_000)
publish(replacement["id"], [replacement, retiring])
assert request("GET", usage, bearer=new_token)[0] == 200
assert request("GET", usage, bearer=old_token)[0] == 200
publish(replacement["id"], [replacement])
assert request("GET", usage, bearer=old_token)[0] == 401
assert request("GET", usage, bearer=new_token)[0] == 200
print("Container deployment passed: verified TLS, auth, quota, replay, rollback, and live key rotation.")
PY


python scripts/db/test_runtime_console.py

docker stop -t 10 "$postgres" >/dev/null
code=$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$SMOKE_HTTP/readyz")
test "$code" = 503
code=$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$SMOKE_HTTP/healthz")
test "$code" = 204
docker start "$postgres" >/dev/null
for _ in {1..30}; do
    code=$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$SMOKE_HTTP/readyz" || true)
    if [[ "$code" = 204 ]]; then
        break
    fi
    sleep 1
done
test "$code" = 204
# Recovery is meaningful only if the same runtime container stayed up.
docker stop -t 10 "$runtime" >/dev/null
test "$(docker inspect -f '{{.State.ExitCode}}' "$runtime")" = 0
echo "Readiness failed closed during storage outage, recovered without an app restart, and exited cleanly on SIGTERM."


# A default deployment must not serve the console or its scripts.
grep -v '^TERA_RRJ_ENABLE_CONSOLE=' "$work/runtime.env" >"$work/runtime-disabled.env"
docker run -d --name "$runtime_disabled" --network "$network" -p 127.0.0.1::8080 \
    --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    -v "$work/server.crt:/tls/ca.crt:ro" -v "$work/keyring:/keys:ro" \
    --env-file "$work/runtime-disabled.env" "$image" >/dev/null
disabled_http="http://$(docker port "$runtime_disabled" 8080/tcp)"
for _ in {1..30}; do
    code=$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$disabled_http/readyz" || true)
    if [[ "$code" = 204 ]]; then
        break
    fi
    sleep 1
done
test "$code" = 204
for asset in /console /console/app.js /console/style.css; do
    code=$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$disabled_http$asset")
    test "$code" = 404
done
echo "Default image configuration serves no console page or assets."
