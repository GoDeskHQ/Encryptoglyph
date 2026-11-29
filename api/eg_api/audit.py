"""EG-08: hash-chained, HMAC-keyed audit log.

Every key operation appends one row: sequence, time, actor, op, key id, result, request id.
Never plaintext or key material. Each row's MAC covers the previous MAC, so deleting,
reordering or editing a row breaks the chain from that point on. ``verify_chain`` checks an
export offline (``python -m eg_api.audit verify export.jsonl``).

Key: ``EG_AUDIT_HMAC_KEY_FILE`` (64 hex chars). Without it the chain is plain SHA-256
(still tamper-evident, but anyone with DB write access could rebuild it); ``/v2/audit/head``
reports ``keyed: false`` so monitoring can alert.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sys
import time
from pathlib import Path

from .db import Database

GENESIS = "0" * 64
FIELDS = ("seq", "at_unix", "actor", "op", "key_id", "result", "request_id")
# Ops that page a human (shipped to Loki/WatchTower as `encryptoglyph.alert` log lines).
ALERT_OPS = {"keys:shred", "keys:disable", "kek:rewrap", "principal-issue", "principal-disable",
             "unseal", "root-use"}
alert_log = logging.getLogger("encryptoglyph.alert")


def load_key() -> bytes | None:
    path = os.environ.get("EG_AUDIT_HMAC_KEY_FILE")
    if not path:
        return None
    raw = Path(path).read_text().strip()
    key = bytes.fromhex(raw)
    if len(key) < 32:
        raise ValueError("EG_AUDIT_HMAC_KEY_FILE must hold at least 32 bytes as hex")
    return key


def row_mac(key: bytes | None, prev: str, row: dict) -> str:
    body = prev.encode() + b"|" + json.dumps({f: row[f] for f in FIELDS}, sort_keys=True).encode()
    if key:
        return hmac.new(key, body, hashlib.sha256).hexdigest()
    return hashlib.sha256(body).hexdigest()


class AuditChain:
    def __init__(self, db: Database, key: bytes | None = None):
        self.db = db
        self.key = key

    def append(self, actor: str, op: str, key_id: str | None, result: str, request_id: str = "") -> dict:
        with self.db.transaction():
            last = self.db.one("SELECT seq, mac FROM eg_audit_chain ORDER BY seq DESC LIMIT 1")
            seq, prev = (last[0] + 1, last[1]) if last else (1, GENESIS)
            row = {"seq": seq, "at_unix": round(time.time(), 6), "actor": actor[:80], "op": op[:40],
                   "key_id": key_id, "result": result[:40], "request_id": request_id[:64]}
            mac = row_mac(self.key, prev, row)
            self.db.execute(
                "INSERT INTO eg_audit_chain (seq, at_unix, actor, op, key_id, result, request_id, prev, mac) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (seq, row["at_unix"], row["actor"], row["op"], key_id, row["result"], row["request_id"], prev, mac),
            )
        if op in ALERT_OPS:
            alert_log.warning("eg-alert op=%s key=%s actor=%s result=%s seq=%d", op, key_id, actor, result, seq)
        return {**row, "prev": prev, "mac": mac}

    def rows(self, after: int = 0, limit: int = 500) -> list[dict]:
        out = self.db.all(
            "SELECT seq, at_unix, actor, op, key_id, result, request_id, prev, mac FROM eg_audit_chain "
            "WHERE seq > ? ORDER BY seq LIMIT ?",
            (after, max(1, min(limit, 5000))),
        )
        return [dict(zip((*FIELDS, "prev", "mac"), r, strict=True)) for r in out]

    def head(self) -> dict:
        last = self.db.one("SELECT seq, mac, at_unix FROM eg_audit_chain ORDER BY seq DESC LIMIT 1")
        seq, mac, at = last if last else (0, GENESIS, None)
        return {"seq": seq, "mac": mac, "at_unix": at, "keyed": self.key is not None}


def verify_chain(rows: list[dict], key: bytes | None, start_prev: str = GENESIS,
                 start_seq: int = 1) -> tuple[bool, str]:
    """Offline check of an export. Returns (ok, reason)."""
    prev, seq = start_prev, start_seq
    for r in rows:
        if r["seq"] != seq:
            return False, f"gap or reorder at seq {seq} (found {r['seq']})"
        if r["prev"] != prev:
            return False, f"prev mismatch at seq {seq}"
        if not hmac.compare_digest(row_mac(key, prev, r), r["mac"]):
            return False, f"mac mismatch at seq {seq}"
        prev, seq = r["mac"], seq + 1
    return True, f"ok {len(rows)} rows, head seq {seq - 1}"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] != "verify":
        print("usage: python -m eg_api.audit verify <export.jsonl>  (EG_AUDIT_HMAC_KEY_FILE for keyed logs)",
              file=sys.stderr)
        return 2
    rows = [json.loads(line) for line in Path(args[1]).read_text().splitlines() if line.strip()]
    start = rows[0] if rows else {"seq": 1, "prev": GENESIS}
    ok, reason = verify_chain(rows, load_key(), start["prev"], start["seq"])
    print(reason)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
