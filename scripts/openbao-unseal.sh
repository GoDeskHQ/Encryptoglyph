#!/bin/sh
# EG-04: unseal after a restart. Each custodian runs this and pastes their share; input is
# hidden and never stored. Any 3 of the 5 shares unseal. SHARE_FILE=... for automation tests.
set -eu
BAO=${BAO:-bao}
while :; do
  if $BAO status >/dev/null 2>&1; then echo "unsealed"; exit 0; fi
  if [ -n "${SHARE_FILE:-}" ]; then share=$(cat "$SHARE_FILE"); SHARE_FILE=""
  else
    printf 'Unseal share: '; stty -echo 2>/dev/null || true; read -r share; stty echo 2>/dev/null || true; echo
  fi
  [ -n "$share" ] || { echo "no share entered; still sealed"; exit 1; }
  $BAO operator unseal "$share" >/dev/null
done
