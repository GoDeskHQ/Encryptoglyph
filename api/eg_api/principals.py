"""App credentials (EG-02).

Every app (GitGoat, Portkyl, ...) gets its own long-lived service token
``egs_<id>_<secret>``. Only SHA-256(token) is stored. A principal is scoped to key-id
prefixes (``gitgoat/``) and an op list, so GitGoat can never open Portkyl's keys.
Service tokens have no 30-day cap (that cap stays on console ``egt_`` tokens); revoke
with ``disable``.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass

from .db import Database

OPS = (
    "keys:create",
    "keys:read",
    "keys:rotate",
    "keys:disable",
    "datakey",
    "wrap",
    "unwrap",
    "rewrap",
)
DEFAULT_OPS = ("keys:create", "keys:read", "datakey", "wrap", "unwrap", "rewrap")
_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
_PREFIX = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}/$")
_TOKEN = re.compile(r"^egs_([a-f0-9]{16})_([A-Za-z0-9_-]{43})$")


def _hash(token: str) -> str:
    return hashlib.sha256(b"encryptoglyph/service-token/v1|" + token.encode()).hexdigest()


@dataclass(frozen=True)
class Principal:
    id: str
    name: str
    key_prefixes: tuple[str, ...]
    ops: tuple[str, ...]
    state: str
    created_unix: float
    last_used_unix: float | None

    def can(self, op: str, key_id: str) -> bool:
        return (
            self.state == "enabled"
            and op in self.ops
            and any(key_id.startswith(prefix) for prefix in self.key_prefixes)
        )

    def public(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "key_prefixes": list(self.key_prefixes),
            "ops": list(self.ops),
            "state": self.state,
            "created_unix": self.created_unix,
            "last_used_unix": self.last_used_unix,
        }


class Principals:
    def __init__(self, db: Database):
        self.db = db

    @staticmethod
    def _from(row) -> Principal:
        pid, name, prefixes, ops, state, created, used = row
        return Principal(pid, name, tuple(json.loads(prefixes)), tuple(json.loads(ops)), state, created, used)

    def issue(self, name: str, key_prefixes: list[str], ops: list[str] | None = None) -> tuple[str, Principal]:
        if not _NAME.fullmatch(name or ""):
            raise ValueError("name must be lowercase letters, digits, dashes")
        if not key_prefixes or not all(_PREFIX.fullmatch(p) for p in key_prefixes):
            raise ValueError("key_prefixes must look like ['app/']")
        chosen = tuple(ops or DEFAULT_OPS)
        if any(op not in OPS for op in chosen):
            raise ValueError("unknown op")
        pid = secrets.token_hex(8)
        token = f"egs_{pid}_{secrets.token_urlsafe(32)}"
        now = time.time()
        if self.db.one("SELECT 1 FROM eg_principals WHERE name = ?", (name,)):
            raise FileExistsError(name)
        self.db.execute(
            "INSERT INTO eg_principals (id, name, token_hash, key_prefixes, ops, state, created_unix) "
            "VALUES (?, ?, ?, ?, ?, 'enabled', ?)",
            (pid, name, _hash(token), json.dumps(sorted(set(key_prefixes))), json.dumps(list(chosen)), now),
        )
        return token, self.get(pid)

    def get(self, pid: str) -> Principal:
        row = self.db.one(
            "SELECT id, name, key_prefixes, ops, state, created_unix, last_used_unix "
            "FROM eg_principals WHERE id = ?",
            (pid,),
        )
        if row is None:
            raise LookupError(pid)
        return self._from(row)

    def resolve(self, token: str) -> Principal | None:
        if not token or not _TOKEN.fullmatch(token):
            return None
        row = self.db.one(
            "SELECT id, name, key_prefixes, ops, state, created_unix, last_used_unix "
            "FROM eg_principals WHERE token_hash = ?",
            (_hash(token),),
        )
        if row is None:
            return None
        principal = self._from(row)
        if principal.state != "enabled":
            return None
        now = time.time()
        if not principal.last_used_unix or now - principal.last_used_unix > 60:
            self.db.execute("UPDATE eg_principals SET last_used_unix = ? WHERE id = ?", (now, principal.id))
        return principal

    def list(self) -> list[dict[str, object]]:
        rows = self.db.all(
            "SELECT id, name, key_prefixes, ops, state, created_unix, last_used_unix "
            "FROM eg_principals ORDER BY name"
        )
        return [self._from(r).public() for r in rows]

    def disable(self, pid: str) -> Principal:
        if self.db.execute("UPDATE eg_principals SET state = 'disabled' WHERE id = ?", (pid,)) != 1:
            raise LookupError(pid)
        return self.get(pid)
