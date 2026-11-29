#!/bin/sh
# EG-04: one-time OpenBao bootstrap for Encryptoglyph. POSIX sh + the bao CLI only, so
# it runs inside the openbao container (docs/OPENBAO-RUNBOOK.md). Safe to rerun: every
# step checks first. Never prints share or token values.
#
#   OUT=/eg-init SECRETS=/eg-secrets POL_DIR=/eg-policies sh /eg-scripts/openbao-init.sh \
#       [--pgp-keys k1.asc,...,k5.asc] [--apps gitgoat,portkyl]
#
#   1. operator init: Shamir 5 shares, threshold 3 (PGP-encrypted per custodian with
#      --pgp-keys). Shares -> $OUT/share-N (0600); hand each to its custodian, delete here.
#   2. unseal with 3 shares (skipped when PGP-encrypted: run openbao-unseal.sh).
#   3. checks the file audit device (declared in config.hcl), transit + kv-v2 + approle, policies.
#   4. AppRole encryptoglyph-service; role_id/secret_id -> $SECRETS (0600) for eg-api.
#   5. per app: transit KEK eg-kek-<app>, policy + AppRole eg-app-<app>.
#   6. revoke the initial root token (KEEP_ROOT=1 to skip). No root token in any env file.
set -eu
BAO=${BAO:-bao}
OUT=${OUT:?set OUT to a private directory for the init output}
SECRETS=${SECRETS:?set SECRETS to the eg-api secrets directory}
HERE=$(cd "$(dirname "$0")" && pwd)
POL_DIR=${POL_DIR:-$HERE/../deploy/openbao/policies}
PGP="" APPS="gitgoat,portkyl"
while [ $# -gt 0 ]; do
  case "$1" in
    --pgp-keys) PGP="$2"; shift 2 ;;
    --apps) APPS="$2"; shift 2 ;;
    *) echo "unknown arg $1" >&2; exit 2 ;;
  esac
done
umask 077
mkdir -p "$OUT" "$SECRETS"
log() { echo "$(date '+%Y-%m-%d %H:%M:%S %Z') $*"; }

if ! $BAO status -format=json 2>/dev/null | grep -q '"initialized": true'; then
  log "initializing (5 shares, threshold 3)"
  if [ -n "$PGP" ]; then
    $BAO operator init -key-shares=5 -key-threshold=3 -pgp-keys="$PGP" > "$OUT/.init.txt"
  else
    $BAO operator init -key-shares=5 -key-threshold=3 > "$OUT/.init.txt"
  fi
  i=1
  while [ $i -le 5 ]; do
    sed -n "s/^Unseal Key $i: //p" "$OUT/.init.txt" > "$OUT/share-$i"
    i=$((i + 1))
  done
  sed -n 's/^Initial Root Token: //p' "$OUT/.init.txt" > "$OUT/root-token"
  rm -f "$OUT/.init.txt"
  chmod 600 "$OUT"/share-* "$OUT/root-token"
  log "init done; shares in $OUT/share-1..5"
else
  log "already initialized"
fi

if $BAO status >/dev/null 2>&1; then :; else
  if [ -n "$PGP" ]; then
    log "sealed; shares are PGP-encrypted: run openbao-unseal.sh with 3 custodians, then rerun"
    exit 3
  fi
  for i in 1 2 3; do
    [ -s "$OUT/share-$i" ] || { log "share-$i missing; run openbao-unseal.sh, then rerun"; exit 3; }
    $BAO operator unseal "$(cat "$OUT/share-$i")" >/dev/null
  done
  log "unsealed"
fi

if [ -s "$OUT/root-token" ]; then
  BAO_TOKEN=$(cat "$OUT/root-token")
else
  : "${BAO_TOKEN:?root token already revoked; export BAO_TOKEN (eg-operator or generate-root, see runbook)}"
fi
export BAO_TOKEN

# Right after unseal a raft node is not active yet, and sys/* calls return 500
# "internal error" for a moment (seen on the GitGoat host runner, EG-06). Wait
# until the API answers authenticated calls, up to 30 s.
n=0
until $BAO secrets list >/dev/null 2>&1; do
  n=$((n + 1)); [ $n -ge 60 ] && { log "OpenBao not active after 30 s"; exit 4; }
  sleep 0.5
done

# OpenBao 2.x only allows declarative audit devices (deploy/openbao/config.hcl).
if $BAO audit list 2>/dev/null | grep -q '^file'; then log "audit device present"; else
  log "WARNING: no file audit device; add the audit block from deploy/openbao/config.hcl"; fi
$BAO secrets list | grep -q '^transit/' || { $BAO secrets enable transit >/dev/null; log "transit on"; }
$BAO secrets list | grep -q '^kv/' || { $BAO secrets enable -path=kv kv-v2 >/dev/null; log "kv-v2 on"; }
$BAO auth list | grep -q '^approle/' || { $BAO auth enable approle >/dev/null; log "approle on"; }

$BAO policy write encryptoglyph-service "$POL_DIR/encryptoglyph-service.hcl" >/dev/null
$BAO policy write eg-operator "$POL_DIR/eg-operator.hcl" >/dev/null
$BAO write auth/approle/role/encryptoglyph-service token_policies=encryptoglyph-service \
  token_ttl=1h token_max_ttl=4h >/dev/null
$BAO read -field=role_id auth/approle/role/encryptoglyph-service/role-id > "$SECRETS/openbao-role-id"
if [ ! -s "$SECRETS/openbao-secret-id" ]; then
  $BAO write -field=secret_id -f auth/approle/role/encryptoglyph-service/secret-id > "$SECRETS/openbao-secret-id"
fi
chmod 600 "$SECRETS/openbao-role-id" "$SECRETS/openbao-secret-id"
log "service AppRole ready; credentials in $SECRETS (0600)"

for app in $(echo "$APPS" | tr ',' ' '); do
  BAO="$BAO" POL_DIR="$POL_DIR" sh "$HERE/openbao-add-app.sh" "$app"
done

if [ -s "$OUT/root-token" ] && [ "${KEEP_ROOT:-0}" != "1" ]; then
  $BAO token revoke -self >/dev/null && rm -f "$OUT/root-token" && log "initial root token revoked"
fi
log "done. Move $OUT/share-* to the 5 custodians and delete them here (runbook step 4)"
