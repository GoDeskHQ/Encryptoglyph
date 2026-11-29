#!/usr/bin/env bash
# EG-09: daily backup of Encryptoglyph key material, run on the host by a systemd timer.
#   * OpenBao Raft snapshot (token from $EG_BACKUP_BAO_TOKEN_FILE, policy eg-backup)
#   * Postgres dump (wrapped key versions, principals, audit chain)
# Both are age-encrypted to the OFFLINE recovery key ($EG_BACKUP_AGE_RECIPIENT, public key
# only on this host), written to $EG_BACKUP_DIR, then pushed with restic when
# RESTIC_REPOSITORY is set. Writes backup-status.json that /v1/status reports.
set -euo pipefail
cd "$(dirname "$0")/../deploy"
: "${EG_BACKUP_DIR:=./backups}" "${EG_BACKUP_KEEP_DAYS:=14}"
: "${EG_BACKUP_AGE_RECIPIENT:?set EG_BACKUP_AGE_RECIPIENT (age1... public key of the offline recovery key)}"
: "${EG_BACKUP_BAO_TOKEN_FILE:?set EG_BACKUP_BAO_TOKEN_FILE (token with the eg-backup policy)}"
mkdir -p "$EG_BACKUP_DIR" && chmod 700 "$EG_BACKUP_DIR"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
STATUS="$EG_BACKUP_DIR/backup-status.json"
fail() { printf '{"ok":false,"at_unix":%s,"error":"%s"}\n' "$(date +%s)" "$1" > "$STATUS"; echo "eg-backup: $1" >&2; exit 1; }
trap 'fail "step failed at line $LINENO"' ERR

SNAP="$EG_BACKUP_DIR/openbao-$STAMP.snap.age"
docker compose exec -T -e BAO_ADDR=http://127.0.0.1:8200 -e BAO_TOKEN="$(cat "$EG_BACKUP_BAO_TOKEN_FILE")" \
  openbao sh -c 'bao operator raft snapshot save /tmp/eg.snap >/dev/null && cat /tmp/eg.snap && rm -f /tmp/eg.snap' \
  | age -r "$EG_BACKUP_AGE_RECIPIENT" -o "$SNAP"
DUMP="$EG_BACKUP_DIR/postgres-$STAMP.dump.age"
docker compose exec -T postgres pg_dump -U encryptoglyph -Fc encryptoglyph \
  | age -r "$EG_BACKUP_AGE_RECIPIENT" -o "$DUMP"
for f in "$SNAP" "$DUMP"; do [ -s "$f" ] || fail "empty $(basename "$f")"; done
sha256sum "$SNAP" "$DUMP" > "$EG_BACKUP_DIR/SHA256SUMS-$STAMP"

if [ -n "${RESTIC_REPOSITORY:-}" ]; then
  restic backup --tag encryptoglyph "$SNAP" "$DUMP" "$EG_BACKUP_DIR/SHA256SUMS-$STAMP" >/dev/null
fi
find "$EG_BACKUP_DIR" -maxdepth 1 -name '*.age' -mtime +"$EG_BACKUP_KEEP_DAYS" -delete
trap - ERR
printf '{"ok":true,"at_unix":%s,"stamp":"%s","files":["%s","%s"],"restic":%s}\n' \
  "$(date +%s)" "$STAMP" "$(basename "$SNAP")" "$(basename "$DUMP")" \
  "$([ -n "${RESTIC_REPOSITORY:-}" ] && echo true || echo false)" > "$STATUS"
echo "eg-backup ok $STAMP"
