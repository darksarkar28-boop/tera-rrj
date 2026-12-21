#!/usr/bin/env bash
# Disposable deployment test. Never point this at a persistent database.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
suffix=$(openssl rand -hex 8)
network="rrj-net-$suffix"
postgres="rrj-db-$suffix"
postgres_restore="rrj-db-restore-$suffix"
runtime="rrj-app-$suffix"
runtime_disabled="rrj-no-console-$suffix"
runtime_restored="rrj-restore-$suffix"
image="rrj-ci:$suffix"
cleanup() {
    docker rm -fv "$runtime" "$runtime_disabled" "$runtime_restored" "$postgres_restore" "$postgres" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    docker image rm "$image" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
start_postgres() {
    local name="$1" alias="$2" input="$3"
    mkdir -p "$input"
    openssl req -new -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$alias" \
        -addext "subjectAltName=DNS:$alias,DNS:localhost" \
        -keyout "$input/server.key" -out "$input/server.crt" >/dev/null 2>&1
    openssl rand -hex 24 >"$input/password"
    docker run -d --name "$name" --network "$network" --network-alias "$alias" \
        -p 127.0.0.1::5432 -v "$input:/input:ro" \
        --entrypoint bash postgres:17 -ec '
            install -o postgres -g postgres -m 0600 /input/server.key /tmp/server.key
            install -o postgres -g postgres -m 0644 /input/server.crt /tmp/server.crt
            install -o postgres -g postgres -m 0600 /input/password /tmp/postgres-password
            export POSTGRES_PASSWORD_FILE=/tmp/postgres-password
            exec docker-entrypoint.sh postgres -c ssl=on -c ssl_key_file=/tmp/server.key -c ssl_cert_file=/tmp/server.crt
        ' >/dev/null
}
docker build -f Dockerfile.runtime -t "$image" .
docker network create "$network" >/dev/null
start_postgres "$postgres" database "$work/source-db"
password=$(cat "$work/source-db/password")
pg_addr=$(docker port "$postgres" 5432/tcp)
export TERA_RRJ_DATABASE_URL="postgresql://postgres:$password@localhost:${pg_addr##*:}/postgres?sslmode=verify-full"
export PGSSLROOTCERT="$work/source-db/server.crt"
for key in smoke-key console-operator console-viewer console-other; do
    python scripts/db/manage_tenant.py generate-key --key-file "$work/$key"
done
export SMOKE_API_KEY="$(cat "$work/smoke-key")"
export CONSOLE_OPERATOR_KEY="$(cat "$work/console-operator")"
export CONSOLE_VIEWER_KEY="$(cat "$work/console-viewer")"
export CONSOLE_OTHER_KEY="$(cat "$work/console-other")"
export SMOKE_OPERATOR_DB_PASSWORD="$(openssl rand -hex 24)"
export SMOKE_DB_PASSWORD="$(openssl rand -hex 24)"
python - <<'PY'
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
    connection.execute(sql.SQL("CREATE ROLE smoke_operator LOGIN PASSWORD {}").format(
        sql.Literal(os.environ["SMOKE_OPERATOR_DB_PASSWORD"])))
    connection.execute("GRANT USAGE ON SCHEMA tera_rrj TO smoke_operator")
    connection.execute("""GRANT SELECT, INSERT, UPDATE (revoked_at_ms, updated_at_ms)
        ON tera_rrj.tera_rrj_auth_api_keys TO smoke_operator""")
    connection.execute("""GRANT SELECT, INSERT, UPDATE (max_units)
        ON tera_rrj.tera_rrj_usage_quotas TO smoke_operator""")
    connection.execute("""GRANT INSERT (operation, tenant_id, target_id, change_ref, previous_limit, new_limit)
        ON tera_rrj.tera_rrj_operator_audit TO smoke_operator""")
    connection.execute(sql.SQL("CREATE ROLE smoke_runtime LOGIN PASSWORD {}").format(
        sql.Literal(os.environ["SMOKE_DB_PASSWORD"])))
    connection.execute("GRANT USAGE ON SCHEMA tera_rrj TO smoke_runtime")
    connection.execute("""GRANT SELECT ON tera_rrj.tera_rrj_auth_api_keys,
                       tera_rrj.tera_rrj_auth_sessions, tera_rrj.tera_rrj_usage_quotas TO smoke_runtime""")
    connection.execute("GRANT SELECT, INSERT ON tera_rrj.tera_rrj_usage_ledger TO smoke_runtime")
    connection.execute("GRANT SELECT, INSERT, UPDATE ON tera_rrj.tera_rrj_feature_state TO smoke_runtime")
PY
export TERA_RRJ_OPERATOR_DATABASE_URL="postgresql://smoke_operator:$SMOKE_OPERATOR_DB_PASSWORD@localhost:${pg_addr##*:}/postgres"
for tenant in smoke console; do
    python scripts/db/manage_tenant.py set-quota --tenant "$tenant" --units 1 --reference CI-BOOTSTRAP
done
register_key() {
    python scripts/db/manage_tenant.py register-key --tenant "$1" --key-id "$2" \
        --actor "$2" --role "$3" --key-file "$work/$2" --reference CI-BOOTSTRAP
}
register_key smoke smoke-key operator
register_key console console-operator operator
register_key console console-viewer viewer
register_key other console-other operator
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
chmod 644 "$work/source-db/server.crt"
printf 'TERA_RRJ_DATABASE_URL=postgresql://smoke_runtime:%s@database:5432/postgres\nTERA_RRJ_BEARER_KEYRING_FILE=/keys/keyring.json\nTERA_RRJ_ENABLED_FEATURES=smoke\nTERA_RRJ_ENABLE_CONSOLE=1\nSSL_CERT_FILE=/tls/ca.crt\n' \
    "$SMOKE_DB_PASSWORD" >"$work/runtime.env"
docker run -d --name "$runtime" --network "$network" -p 127.0.0.1::8080 \
    --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    -v "$work/source-db/server.crt:/tls/ca.crt:ro" -v "$work/keyring:/keys:ro" \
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

python scripts/db/manage_tenant.py revoke-key --tenant console --key-id console-viewer --reference CI-REVOKE
python scripts/db/manage_tenant.py revoke-key --tenant console --key-id console-viewer --reference CI-REVOKE
python - <<'PY'
import os
import urllib.error
import urllib.request

import psycopg

from scripts.db.manage_tenant import connect_verified

request = urllib.request.Request(os.environ["SMOKE_HTTP"] + "/api/v1/usage",
                                 headers={"X-API-Key": os.environ["CONSOLE_VIEWER_KEY"]})
try:
    with urllib.request.urlopen(request, timeout=4):
        raise AssertionError("The revoked key still authenticates")
except urllib.error.HTTPError as error:
    assert error.code == 401, error.code
with connect_verified(os.environ["TERA_RRJ_OPERATOR_DATABASE_URL"]) as connection:
    try:
        connection.execute("DELETE FROM tera_rrj.tera_rrj_operator_audit")
        raise AssertionError("The operator role can delete audit rows")
    except psycopg.errors.InsufficientPrivilege:
        pass
with psycopg.connect(os.environ["TERA_RRJ_DATABASE_URL"], connect_timeout=4) as connection:
    count, login = connection.execute("""SELECT count(*), min(operator_login)
        FROM tera_rrj.tera_rrj_operator_audit WHERE operation = 'revoke-key'
        AND tenant_id = 'console' AND target_id = 'console-viewer'""").fetchone()
    assert (count, login) == (1, "smoke_operator"), (count, login)
print("Tenant operator CLI passed: verified TLS, restricted grants, live revocation and single audit entry.")
PY


# A default deployment must not serve the console or its scripts.
grep -v '^TERA_RRJ_ENABLE_CONSOLE=' "$work/runtime.env" >"$work/runtime-disabled.env"
docker run -d --name "$runtime_disabled" --network "$network" -p 127.0.0.1::8080 \
    --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    -v "$work/source-db/server.crt:/tls/ca.crt:ro" -v "$work/keyring:/keys:ro" \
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

# A read-only connection is not sufficient for readiness.
# Keep only column-scoped UPDATE grants and initially omit one required column.
python - <<'PY'
import os
import psycopg

with psycopg.connect(os.environ["TERA_RRJ_DATABASE_URL"]) as connection:
    connection.execute("REVOKE UPDATE ON tera_rrj.tera_rrj_feature_state FROM smoke_runtime")
    connection.execute("""GRANT UPDATE (status, payload_json, audit_checksum, deleted_at_ms, updated_at_ms)
        ON tera_rrj.tera_rrj_feature_state TO smoke_runtime""")
PY
for endpoint in "$SMOKE_HTTP" "$disabled_http"; do
    test "$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$endpoint/readyz")" = 503
    test "$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$endpoint/healthz")" = 204
done
python - <<'PY'
import os
import psycopg

with psycopg.connect(os.environ["TERA_RRJ_DATABASE_URL"]) as connection:
    connection.execute("GRANT UPDATE (version) ON tera_rrj.tera_rrj_feature_state TO smoke_runtime")
PY
for endpoint in "$SMOKE_HTTP" "$disabled_http"; do
    test "$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$endpoint/readyz")" = 204
done
python - <<'PY'
import json
import os
import urllib.request

req = urllib.request.Request(
    os.environ["SMOKE_HTTP"] + "/api/v1/features/smoke/state/one",
    data=json.dumps({"version": 1, "payload": {"checked_column_grants": True}}).encode(),
    headers={"Content-Type": "application/json", "X-API-Key": os.environ["SMOKE_API_KEY"]},
    method="PUT",
)
with urllib.request.urlopen(req, timeout=4) as response:
    assert response.status == 200
    assert json.loads(response.read())["version"] == 2
PY
echo "Both replicas detected incomplete write grants, recovered, and accepted a versioned update."

# Both processes are alive when the new tenant is provisioned and revoked.
python scripts/db/manage_tenant.py generate-key --key-file "$work/replica-key"
export REPLICA_SMOKE_API_KEY="$(cat "$work/replica-key")"
python scripts/db/check_runtime_replicas.py "$SMOKE_HTTP" "$disabled_http" unissued
python scripts/db/manage_tenant.py set-quota --tenant replicas --units 1 --reference CI-REPLICA
register_key replicas replica-key operator
python scripts/db/check_runtime_replicas.py "$SMOKE_HTTP" "$disabled_http" active
python scripts/db/manage_tenant.py revoke-key --tenant replicas --key-id replica-key --reference CI-REPLICA
python scripts/db/check_runtime_replicas.py "$SMOKE_HTTP" "$disabled_http" revoked
unset REPLICA_SMOKE_API_KEY

# Rehearse across two disposable PostgreSQL clusters. Restore schema, rows and
# ACLs without exporting cluster roles or reusing either database password.
restore_dir="$work/restore-db"
start_postgres "$postgres_restore" database-restore "$restore_dir"
chmod 644 "$restore_dir/server.crt"
restore_addr=$(docker port "$postgres_restore" 5432/tcp)
export RESTORE_DB_PORT="${restore_addr##*:}"
export RESTORE_DB_CERT="$restore_dir/server.crt"
export RESTORE_ADMIN_PASSWORD="$(cat "$restore_dir/password")"
export RESTORE_RUNTIME_PASSWORD="$(openssl rand -hex 24)"
export RESTORE_OPERATOR_PASSWORD="$(openssl rand -hex 24)"
python - <<'RESTORE_PY'
import os
import time

import psycopg
from psycopg import sql

settings = dict(host="localhost", port=os.environ["RESTORE_DB_PORT"], sslmode="verify-full",
                sslrootcert=os.environ["RESTORE_DB_CERT"], dbname="postgres", connect_timeout=2)
for _ in range(60):
    try:
        connection = psycopg.connect(user="postgres", password=os.environ["RESTORE_ADMIN_PASSWORD"],
                                     autocommit=True, **settings)
        break
    except psycopg.OperationalError:
        time.sleep(1)
else:
    raise RuntimeError("Restore cluster did not become ready over verified TLS")
with connection:
    before = connection.execute("SELECT to_regnamespace('tera_rrj')").fetchone()
    assert before == (None,), "Restore target was not empty"
    for role, secret in (("smoke_runtime", "RESTORE_RUNTIME_PASSWORD"),
                         ("smoke_operator", "RESTORE_OPERATOR_PASSWORD")):
        connection.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
            sql.Identifier(role), sql.Literal(os.environ[secret])))
    connection.execute("CREATE DATABASE foundation_restore TEMPLATE template0")
RESTORE_PY
docker exec --user postgres "$postgres" pg_dump --no-password --username=postgres \
    --dbname=postgres --schema=tera_rrj --format=custom >"$work/foundation.dump"
docker exec -i --user postgres "$postgres_restore" pg_restore --no-password --username=postgres \
    --dbname=foundation_restore --exit-on-error --single-transaction <"$work/foundation.dump"
python - <<'RESTORE_PY'
import os

import psycopg
from scripts.db.migrate_postgres import apply_migrations

settings = dict(host="localhost", port=os.environ["RESTORE_DB_PORT"], sslmode="verify-full",
                sslrootcert=os.environ["RESTORE_DB_CERT"], dbname="foundation_restore",
                connect_timeout=4)
with psycopg.connect(user="postgres", password=os.environ["RESTORE_ADMIN_PASSWORD"],
                     autocommit=True, **settings) as connection:
    assert connection.execute("SELECT current_database()").fetchone() == ("foundation_restore",)
    assert apply_migrations(connection) == [], "Restore lost some of the migration ledger"
    roles = connection.execute("""SELECT rolname, rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls
        FROM pg_catalog.pg_roles WHERE rolname IN ('smoke_operator', 'smoke_runtime')
        ORDER BY rolname""").fetchall()
    assert roles == [("smoke_operator", False), ("smoke_runtime", False)]
with psycopg.connect(user="smoke_operator", password=os.environ["RESTORE_OPERATOR_PASSWORD"],
                     **settings) as connection:
    permitted = connection.execute("""SELECT
        has_column_privilege(current_user, 'tera_rrj.tera_rrj_operator_audit', 'operation', 'INSERT'),
        has_table_privilege(current_user, 'tera_rrj.tera_rrj_operator_audit', 'DELETE')
        """).fetchone()
    assert permitted == (True, False), "Restore did not preserve least-privilege audit grants"
RESTORE_PY

grep -v '^TERA_RRJ_DATABASE_URL=' "$work/runtime-disabled.env" >"$work/runtime-restore.env"
printf 'TERA_RRJ_DATABASE_URL=postgresql://smoke_runtime:%s@database-restore:5432/foundation_restore\n' \
    "$RESTORE_RUNTIME_PASSWORD" >>"$work/runtime-restore.env"
unset RESTORE_ADMIN_PASSWORD RESTORE_OPERATOR_PASSWORD RESTORE_RUNTIME_PASSWORD
docker run -d --name "$runtime_restored" --network "$network" -p 127.0.0.1::8080 \
    --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    -v "$restore_dir/server.crt:/tls/ca.crt:ro" -v "$work/keyring:/keys:ro" \
    --env-file "$work/runtime-restore.env" "$image" >/dev/null
restored_http="http://$(docker port "$runtime_restored" 8080/tcp)"
for _ in {1..30}; do
    code=$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$restored_http/readyz" || true)
    if [[ "$code" = 204 ]]; then
        break
    fi
    sleep 1
done
test "$code" = 204
RESTORED_HTTP="$restored_http" python - <<'RESTORE_PY'
import json
import os
from urllib.request import Request, urlopen

from scripts.db.check_runtime_replicas import request, STATE, USAGE

restored = os.environ["RESTORED_HTTP"]
source = os.environ["SMOKE_HTTP"]
smoke = os.environ["SMOKE_API_KEY"]
revoked = os.environ["CONSOLE_VIEWER_KEY"]
other = os.environ["CONSOLE_OTHER_KEY"]
assert request(restored, USAGE, revoked)[0] == 401
assert request(restored, f"{STATE}/one", other)[0] == 404
code, payload = request(restored, f"{STATE}/one", smoke)
record = json.loads(payload)
assert code == 200 and record["version"] == 2
assert json.loads(record["payload_json"]) == {"checked_column_grants": True}
assert request(restored, STATE, smoke, job="one")[0] == 200
assert request(restored, STATE, smoke, job="after-restore")[0] == 429
assert request(restored, f"{STATE}/after-restore", smoke)[0] == 404
code, payload = request(restored, USAGE, smoke)
assert code == 200 and json.loads(payload) == {"units": 1}
# The same container config must not accidentally point back at the source.
update = Request(restored + STATE + "/one", method="PUT",
                 headers={"Content-Type": "application/json", "X-API-Key": smoke},
                 data=json.dumps({"version": 2, "payload": {"restore_only": True}}).encode())
with urlopen(update, timeout=4) as response:
    assert response.status == 200 and json.load(response)["version"] == 3
code, payload = request(source, f"{STATE}/one", smoke)
assert code == 200 and json.loads(payload)["version"] == 2
RESTORE_PY
echo "Cross-cluster restore preserved migration history, minimum grants, tenant state, quota, replay and revocation."

docker stop -t 10 "$postgres" >/dev/null
for endpoint in "$SMOKE_HTTP" "$disabled_http"; do
    code=$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$endpoint/readyz")
    test "$code" = 503
    code=$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$endpoint/healthz")
    test "$code" = 204
done
# The restored runtime depends on the second cluster, not the stopped source.
test "$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$restored_http/readyz")" = 204
docker start "$postgres" >/dev/null
for endpoint in "$SMOKE_HTTP" "$disabled_http"; do
    for _ in {1..30}; do
        code=$(curl -sS --max-time 4 -o /dev/null -w '%{http_code}' "$endpoint/readyz" || true)
        if [[ "$code" = 204 ]]; then
            break
        fi
        sleep 1
    done
    test "$code" = 204
done
# Recovery is meaningful only if the same runtime containers stayed up.
for app in "$runtime" "$runtime_disabled" "$runtime_restored"; do
    docker stop -t 10 "$app" >/dev/null
    test "$(docker inspect -f '{{.State.ExitCode}}' "$app")" = 0
done
echo "Both replicas failed readiness during storage outage, recovered without restart, and exited cleanly on SIGTERM."
