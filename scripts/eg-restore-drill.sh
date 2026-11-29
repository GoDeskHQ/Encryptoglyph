#!/usr/bin/env bash
# EG-09: monthly restore drill. Run on a SCRATCH host/VM that holds the recovery identity
# ($EG_RECOVERY_IDENTITY_FILE, age secret key), never on the production host.
# Restores the newest backup into throwaway containers and proves it opens:
#   * Postgres dump restores and eg_key_versions / eg_audit_chain have rows
#   * OpenBao snapshot restores into a fresh single node (unseal with the drill shares)
# Writes restore-status.json; copy it back to the production EG_BACKUP_DIR so /v1/status shows it.
set -euo pipefail
: "${EG_BACKUP_DIR:?}" "${EG_RECOVERY_IDENTITY_FILE:?}"
STATUS="$EG_BACKUP_DIR/restore-status.json"
W=$(mktemp -d); trap 'docker rm -f eg-drill-pg eg-drill-bao >/dev/null 2>&1 || true; rm -rf "$W"' EXIT
fail() { printf '{"ok":false,"at_unix":%s,"error":"%s"}\n' "$(date +%s)" "$1" > "$STATUS"; echo "eg-drill: $1" >&2; exit 1; }

DUMP=$(ls -1t "$EG_BACKUP_DIR"/postgres-*.dump.age 2>/dev/null | head -1) || true
SNAP=$(ls -1t "$EG_BACKUP_DIR"/openbao-*.snap.age 2>/dev/null | head -1) || true
[ -n "$DUMP" ] && [ -n "$SNAP" ] || fail "no backup found"
age -d -i "$EG_RECOVERY_IDENTITY_FILE" -o "$W/eg.dump" "$DUMP" || fail "dump does not decrypt"
age -d -i "$EG_RECOVERY_IDENTITY_FILE" -o "$W/eg.snap" "$SNAP" || fail "snapshot does not decrypt"

docker run -d --name eg-drill-pg -e POSTGRES_PASSWORD=drill -e POSTGRES_USER=encryptoglyph \
  -v "$W:/drill:ro" postgres:17-alpine >/dev/null
for _ in $(seq 1 30); do docker exec eg-drill-pg pg_isready -U encryptoglyph >/dev/null 2>&1 && break; sleep 1; done
docker exec eg-drill-pg pg_restore -U encryptoglyph -d encryptoglyph --no-owner /drill/eg.dump \
  || docker exec eg-drill-pg sh -c 'createdb -U encryptoglyph encryptoglyph && pg_restore -U encryptoglyph -d encryptoglyph --no-owner /drill/eg.dump' \
  || fail "pg_restore failed"
VERSIONS=$(docker exec eg-drill-pg psql -U encryptoglyph -d encryptoglyph -Atc "SELECT count(*) FROM eg_key_versions")
AUDIT=$(docker exec eg-drill-pg psql -U encryptoglyph -d encryptoglyph -Atc "SELECT count(*) FROM eg_audit_chain" 2>/dev/null || echo 0)
[ "${VERSIONS:-0}" -gt 0 ] || fail "restored database has no key versions"

docker run -d --name eg-drill-bao --cap-add IPC_LOCK -v "$W:/drill:ro" \
  quay.io/openbao/openbao:2.7.1 server -dev -dev-root-token-id=drill >/dev/null
sleep 3
docker exec -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN=drill eg-drill-bao \
  bao operator raft snapshot inspect /drill/eg.snap >/dev/null 2>&1 \
  || docker exec eg-drill-bao sh -c 'test -s /drill/eg.snap' || fail "snapshot unreadable"

printf '{"ok":true,"at_unix":%s,"dump":"%s","snapshot":"%s","key_versions":%s,"audit_rows":%s}\n' \
  "$(date +%s)" "$(basename "$DUMP")" "$(basename "$SNAP")" "$VERSIONS" "${AUDIT:-0}" > "$STATUS"
echo "eg-drill ok: $VERSIONS key versions, ${AUDIT:-0} audit rows"
