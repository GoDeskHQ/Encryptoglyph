#!/usr/bin/env bash
# End-to-end as a real client (EG-01..04): a fresh non-dev OpenBao (raft, Shamir 3-of-5,
# bootstrapped by openbao-init.sh), eg-api under uvicorn with the AppRole KEK provider,
# a service principal from the admin CLI, then wrap/unwrap/datakey/rotate over HTTP with
# eg_crypto.service.ServiceClient, an eg-api restart, and an OpenBao seal/unseal cycle.
#
# Needs: bao on PATH, python with api/requirements.txt. DB: SQLite in a temp dir, or set
# EG_E2E_DATABASE_URL=postgresql://... (an empty database). Prints no secrets.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
W=$(mktemp -d); trap 'kill ${API_PID:-} ${BAO_PID:-} 2>/dev/null || true; rm -rf "$W"' EXIT
# Free ports by default: the CI runner is host-mode, so a leftover server from an earlier
# (killed) run must not answer for this one.
free_port() { python -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])'; }
BPORT=${EG_E2E_BAO_PORT:-$(free_port)}; APORT=${EG_E2E_API_PORT:-$(free_port)}
[ "$BPORT" != "$APORT" ] || APORT=$(free_port)
export BAO_ADDR=http://127.0.0.1:$BPORT
mkdir -p "$W/raft" "$W/audit"
cat > "$W/bao.hcl" <<HCL
ui = false
disable_mlock = true
listener "tcp" { address = "127.0.0.1:$BPORT" tls_disable = true }
storage "raft" { path = "$W/raft" node_id = "e2e" }
api_addr = "http://127.0.0.1:$BPORT"
cluster_addr = "http://127.0.0.1:$((BPORT + 1))"
audit "file" "file" { options { file_path = "$W/audit/audit.log" } }
HCL
bao server -config="$W/bao.hcl" > "$W/bao.log" 2>&1 & BAO_PID=$!
# EG_E2E_PIDFILE: CI's always() step kills these if the job is cancelled (traps don't run on SIGKILL).
track() { [ -z "${EG_E2E_PIDFILE:-}" ] || echo "$1" >> "$EG_E2E_PIDFILE"; }
track "$BAO_PID"
for _ in $(seq 1 30); do curl -s "$BAO_ADDR/v1/sys/health" >/dev/null && break; sleep 0.5; done
OUT="$W/init" SECRETS="$W/secrets" sh "$ROOT/scripts/openbao-init.sh" --apps gitgoat,portkyl

export EG_KEK_PROVIDER=openbao EG_OPENBAO_ADDR=$BAO_ADDR \
  EG_OPENBAO_ROLE_ID_FILE="$W/secrets/openbao-role-id" EG_OPENBAO_SECRET_ID_FILE="$W/secrets/openbao-secret-id" \
  EG_DATABASE_URL=${EG_E2E_DATABASE_URL:-sqlite:///$W/eg.db} EG_KEY_CACHE_TTL=0 BUILD_SHA=e2e
start_api() {
  # exec so API_PID is uvicorn itself; killing a subshell would orphan the server.
  (cd "$ROOT/api" && exec python -m uvicorn main:app --host 127.0.0.1 --port "$APORT" > "$W/api.log" 2>&1) & API_PID=$!; track "$API_PID"
  for _ in $(seq 1 40); do
    kill -0 "$API_PID" 2>/dev/null || { echo "eg-api exited"; tail -20 "$W/api.log"; exit 1; }
    curl -fs "http://127.0.0.1:$APORT/healthz" >/dev/null && return; sleep 0.25
  done
  echo "eg-api did not start"; tail -20 "$W/api.log"; exit 1
}
start_api
(cd "$ROOT/api" && python -m eg_api.admin issue-principal "gitgoat-e2e-$$" --prefix gitgoat/ \
   --op keys:create --op keys:read --op keys:rotate --op datakey --op wrap --op unwrap --op rewrap) \
  | python -c "import json,sys;print(json.load(sys.stdin)['token'])" > "$W/token"
(cd "$ROOT/api" && python -m eg_api.admin issue-principal "nokek-e2e-$$" --prefix nokek/) \
  | python -c "import json,sys;print(json.load(sys.stdin)['token'])" > "$W/token-nokek"
chmod 600 "$W"/token*

export EG_URL=http://127.0.0.1:$APORT EG_TOKEN_FILE=$W/token EG_STATE=$W/state.json
cd "$ROOT/api"
python - <<'PY'
import json, os
from eg_crypto.service import ServiceClient, ServiceError
eg = ServiceClient(os.environ["EG_URL"], token_file=os.environ["EG_TOKEN_FILE"], dek_cache_ttl=0)
print("whoami:", eg.whoami()["name"])
info = eg.ensure_key("gitgoat/tokens", tenant="gitgoat", purpose="forge-tokens", rotation_days=90)
assert info["kek_provider"] == "openbao", info
ct = eg.wrap("gitgoat/tokens", b"ghp_example_token", table="forge_tokens", record_id="7", field="token_enc")
pt, stale = eg.unwrap("gitgoat/tokens", ct, table="forge_tokens", record_id="7", field="token_enc")
assert pt == b"ghp_example_token" and not stale
dk = eg.datakey("gitgoat/tokens", table="webhooks")
assert eg.decrypt_datakey("gitgoat/tokens", dk.wrapped_dek, table="webhooks") == dk.dek
try:
    eg.wrap("portkyl/seal", b"x")
    raise SystemExit("cross-app wrap should be refused")
except ServiceError as e:
    assert e.status == 403
json.dump({"ct": ct, "wrapped_dek": dk.wrapped_dek, "dek": dk.dek.hex()}, open(os.environ["EG_STATE"], "w"))
print("wrap/unwrap/datakey over HTTP via OpenBao transit: ok")
PY
# A principal whose app has no transit KEK gets a clean 503 (eg-api cannot create KEKs).
python - <<PY
from eg_crypto.service import ServiceClient, ServiceError
eg = ServiceClient("$EG_URL", token_file="$W/token-nokek")
try:
    eg.create_key("nokek/k", tenant="t", purpose="p"); raise SystemExit("expected 503")
except ServiceError as e:
    assert e.status == 503, e
print("un-onboarded app refused (KEK creation is operator-only): ok")
PY

echo "restarting eg-api"; kill "$API_PID"; wait "$API_PID" 2>/dev/null || true; start_api
python - <<'PY'
import json, os
from eg_crypto.service import ServiceClient
eg = ServiceClient(os.environ["EG_URL"], token_file=os.environ["EG_TOKEN_FILE"], dek_cache_ttl=0)
s = json.load(open(os.environ["EG_STATE"]))
pt, _ = eg.unwrap("gitgoat/tokens", s["ct"], table="forge_tokens", record_id="7", field="token_enc")
assert pt == b"ghp_example_token"
assert eg.decrypt_datakey("gitgoat/tokens", s["wrapped_dek"], table="webhooks").hex() == s["dek"]
eg.rotate("gitgoat/tokens")
pt, stale = eg.unwrap("gitgoat/tokens", s["ct"], table="forge_tokens", record_id="7", field="token_enc")
assert stale
new, did = eg.rewrap("gitgoat/tokens", s["ct"], table="forge_tokens", record_id="7", field="token_enc")
assert did and eg.unwrap("gitgoat/tokens", new, table="forge_tokens", record_id="7", field="token_enc")[0] == pt
print("after restart: old blob + wrapped DEK open; rotate + rewrap: ok")
PY

echo "sealing OpenBao (simulated outage)"
kill "$BAO_PID"; wait "$BAO_PID" 2>/dev/null || true
bao server -config="$W/bao.hcl" > "$W/bao2.log" 2>&1 & BAO_PID=$!; track "$BAO_PID"
for _ in $(seq 1 30); do curl -s "$BAO_ADDR/v1/sys/health" >/dev/null && break; sleep 0.5; done
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$EG_URL/v2/unwrap" -H "Authorization: Bearer $(cat "$W/token")" \
  -H 'Content-Type: application/json' -d "{\"key_id\":\"gitgoat/tokens\",\"ciphertext_b64\":\"$(python -c "import json;print(json.load(open('$EG_STATE'))['ct'])")\",\"context\":{\"table\":\"forge_tokens\",\"record_id\":\"7\",\"field\":\"token_enc\"}}")
echo "while sealed (cache off): HTTP $code"; [ "$code" = 503 ]
for i in 2 4 5; do SHARE_FILE="$W/init/share-$i" sh "$ROOT/scripts/openbao-unseal.sh" >/dev/null || true; done
bao status >/dev/null && echo "unsealed with shares 2,4,5"
# sys/health is 200 only once the raft node is unsealed AND active.
for _ in $(seq 1 60); do curl -fs "$BAO_ADDR/v1/sys/health" >/dev/null && break; sleep 0.5; done
python - <<'PY'
import json, os
from eg_crypto.service import ServiceClient
eg = ServiceClient(os.environ["EG_URL"], token_file=os.environ["EG_TOKEN_FILE"], dek_cache_ttl=0)
s = json.load(open(os.environ["EG_STATE"]))
assert eg.unwrap("gitgoat/tokens", s["ct"], table="forge_tokens", record_id="7", field="token_enc")[0] == b"ghp_example_token"
print("after unseal: ok")
PY
if grep -q "ghp_example_token" "$W/audit/audit.log" "$W/api.log"; then echo "plaintext leaked to logs"; exit 1; fi
echo "E2E PASS"
