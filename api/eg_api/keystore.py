"""Persistent named keys (EG-01).

A named key (``<app>/<name>``) has numbered versions. Each version is a random 32-byte
Encryptoglyph root key, stored only as ``KEK.wrap(root, aad=key_id|version)``. Envelopes
carry the version kid (``<app>.<name>.v<N>``) in their header, so any version still
active opens old blobs and rotation never needs a flag day.

Unwrapped roots are cached in memory for ``EG_KEY_CACHE_TTL`` seconds (default 300) so
a short KEK outage does not stop decrypts; a restart re-unwraps from the database.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass

from eg_crypto import Keyring, parse_header
from eg_crypto.envelope import fingerprint

from .db import Database
from .kek import KekProvider

KEY_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}/[a-z0-9][a-z0-9._-]{0,63}$")
TENANT = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


class KeyNotFound(LookupError):
    pass


class KeyDisabled(PermissionError):
    pass


class KeyVersionRetired(PermissionError):
    """Blob was sealed under a version below the key's ``min_version``."""


@dataclass(frozen=True)
class KeyInfo:
    key_id: str
    app: str
    tenant: str
    purpose: str
    current_version: int
    min_version: int
    state: str
    kek_provider: str
    kek_ref: str
    rotation_days: int | None
    created_unix: float
    rotated_unix: float | None
    versions: tuple[dict, ...] = ()

    def public(self) -> dict[str, object]:
        rotation_due = None
        if self.rotation_days:
            base = self.rotated_unix or self.created_unix
            rotation_due = base + self.rotation_days * 86400
        return {
            "key_id": self.key_id,
            "app": self.app,
            "tenant": self.tenant,
            "purpose": self.purpose,
            "current_version": self.current_version,
            "min_version": self.min_version,
            "state": self.state,
            "kek_provider": self.kek_provider,
            "rotation_days": self.rotation_days,
            "rotation_due_unix": rotation_due,
            "rotation_overdue": bool(rotation_due and rotation_due < time.time()),
            "created_unix": self.created_unix,
            "rotated_unix": self.rotated_unix,
            "versions": list(self.versions),
        }


def kid_for(key_id: str, version: int) -> str:
    return f"{key_id.replace('/', '.')}.v{version}"


def _aad(key_id: str, version: int) -> bytes:
    return f"encryptoglyph/key-version/v1|{key_id}|{version}".encode()


class KeyStore:
    def __init__(self, db: Database, kek: KekProvider, *, cache_ttl: float | None = None):
        self.db = db
        self.kek = kek
        self.cache_ttl = float(os.environ.get("EG_KEY_CACHE_TTL", "300")) if cache_ttl is None else cache_ttl
        self._cache: dict[tuple[str, int], tuple[bytes, float]] = {}
        self._lock = threading.Lock()

    # -- metadata --------------------------------------------------------------------
    def _row(self, key_id: str) -> KeyInfo:
        row = self.db.one(
            "SELECT key_id, app, tenant, purpose, current_version, min_version, state, "
            "kek_provider, kek_ref, rotation_days, created_unix, rotated_unix "
            "FROM eg_keys WHERE key_id = ?",
            (key_id,),
        )
        if row is None:
            raise KeyNotFound(key_id)
        versions = tuple(
            {"version": v, "kid": kid, "fingerprint": fp, "state": st, "created_unix": c}
            for v, kid, fp, st, c in self.db.all(
                "SELECT version, kid, fingerprint, state, created_unix FROM eg_key_versions "
                "WHERE key_id = ? ORDER BY version",
                (key_id,),
            )
        )
        return KeyInfo(*row, versions=versions)

    def get(self, key_id: str) -> KeyInfo:
        return self._row(key_id)

    def list(self, prefixes: tuple[str, ...] = ("",)) -> list[dict[str, object]]:
        rows = self.db.all("SELECT key_id FROM eg_keys ORDER BY key_id")
        return [
            self._row(r[0]).public()
            for r in rows
            if any(r[0].startswith(p) for p in prefixes)
        ]

    # -- lifecycle -------------------------------------------------------------------
    def create(
        self, key_id: str, *, tenant: str, purpose: str, rotation_days: int | None = None
    ) -> KeyInfo:
        if not KEY_ID.fullmatch(key_id):
            raise ValueError("key_id must look like app/name (lowercase)")
        if not TENANT.fullmatch(tenant) or not TENANT.fullmatch(purpose):
            raise ValueError("invalid tenant or purpose")
        if rotation_days is None and os.environ.get("EG_DEFAULT_ROTATION_DAYS"):
            rotation_days = int(os.environ["EG_DEFAULT_ROTATION_DAYS"])
        if rotation_days is not None and not 1 <= rotation_days <= 3650:
            raise ValueError("rotation_days must be 1..3650")
        app = key_id.split("/", 1)[0]
        ref = self.kek.ref_for(app)
        self.kek.ensure(ref)
        root = secrets.token_bytes(32)
        wrapped = self.kek.wrap(ref, root, _aad(key_id, 1))
        now = time.time()
        with self.db.transaction():
            if self.db.one("SELECT 1 FROM eg_keys WHERE key_id = ?", (key_id,)):
                raise FileExistsError(key_id)
            self.db.execute(
                "INSERT INTO eg_keys (key_id, app, tenant, purpose, current_version, min_version, "
                "state, kek_provider, kek_ref, rotation_days, created_unix) "
                "VALUES (?, ?, ?, ?, 1, 1, 'enabled', ?, ?, ?, ?)",
                (key_id, app, tenant, purpose, self.kek.name, ref, rotation_days, now),
            )
            self.db.execute(
                "INSERT INTO eg_key_versions (key_id, version, kid, wrapped, fingerprint, state, "
                "created_unix) VALUES (?, 1, ?, ?, ?, 'active', ?)",
                (key_id, kid_for(key_id, 1), wrapped, fingerprint(root), now),
            )
        self._put(key_id, 1, root)
        return self._row(key_id)

    def rotate(self, key_id: str) -> KeyInfo:
        info = self._row(key_id)
        if info.state != "enabled":
            raise KeyDisabled(key_id)
        version = info.current_version + 1
        root = secrets.token_bytes(32)
        wrapped = self.kek.wrap(info.kek_ref, root, _aad(key_id, version))
        now = time.time()
        with self.db.transaction():
            self.db.execute(
                "INSERT INTO eg_key_versions (key_id, version, kid, wrapped, fingerprint, state, "
                "created_unix) VALUES (?, ?, ?, ?, ?, 'active', ?)",
                (key_id, version, kid_for(key_id, version), wrapped, fingerprint(root), now),
            )
            changed = self.db.execute(
                "UPDATE eg_keys SET current_version = ?, rotated_unix = ? "
                "WHERE key_id = ? AND current_version = ?",
                (version, now, key_id, info.current_version),
            )
            if changed != 1:
                raise RuntimeError("concurrent rotation")
        self._put(key_id, version, root)
        return self._row(key_id)

    def set_min_version(self, key_id: str, min_version: int) -> KeyInfo:
        info = self._row(key_id)
        if not 1 <= min_version <= info.current_version:
            raise ValueError("min_version must be 1..current_version")
        self.db.execute(
            "UPDATE eg_keys SET min_version = ? WHERE key_id = ?", (min_version, key_id)
        )
        self.db.execute(
            "UPDATE eg_key_versions SET state = 'retired' WHERE key_id = ? AND version < ?",
            (key_id, min_version),
        )
        with self._lock:
            for version in range(1, min_version):
                self._cache.pop((key_id, version), None)
        return self._row(key_id)

    def set_state(self, key_id: str, state: str) -> KeyInfo:
        if state not in {"enabled", "disabled"}:
            raise ValueError("state must be enabled or disabled")
        self._row(key_id)
        self.db.execute("UPDATE eg_keys SET state = ? WHERE key_id = ?", (state, key_id))
        if state == "disabled":
            with self._lock:
                for cached in [k for k in self._cache if k[0] == key_id]:
                    self._cache.pop(cached, None)
        return self._row(key_id)

    # -- scheduled rotation and crypto-shred (EG-07) -----------------------------------
    def due_for_rotation(self, now: float | None = None) -> list[str]:
        """Enabled keys whose rotation_days schedule has passed."""
        now = time.time() if now is None else now
        due = []
        for (key_id,) in self.db.all("SELECT key_id FROM eg_keys WHERE state = 'enabled' ORDER BY key_id"):
            info = self._row(key_id)
            if info.rotation_days:
                base = info.rotated_unix or info.created_unix
                if base + info.rotation_days * 86400 <= now:
                    due.append(key_id)
        return due

    def rotate_due(self, now: float | None = None) -> list[dict[str, object]]:
        """Rotate every overdue key. Run from a server timer (``eg_api.admin rotate-due``)."""
        out = []
        for key_id in self.due_for_rotation(now):
            info = self.rotate(key_id)
            out.append({"key_id": key_id, "current_version": info.current_version})
        return out

    def shred_version(self, key_id: str, version: int) -> dict[str, object]:
        """Destroy a retired version's wrapped root. Blobs under it can never be opened again.

        Only versions below ``min_version`` (already retired after a full rewrap pass) can be
        shredded. Returns a receipt: what was destroyed, its fingerprint, when, and a digest.
        """
        info = self._row(key_id)
        if not 1 <= version < info.min_version:
            raise ValueError("only versions below min_version can be shredded; rewrap and raise min_version first")
        row = self.db.one(
            "SELECT kid, fingerprint, state FROM eg_key_versions WHERE key_id = ? AND version = ?",
            (key_id, version),
        )
        if row is None:
            raise KeyNotFound(f"{key_id} v{version}")
        kid, fp, state = row
        if state == "shredded":
            raise ValueError("version already shredded")
        now = time.time()
        self.db.execute(
            "UPDATE eg_key_versions SET wrapped = '', state = 'shredded' WHERE key_id = ? AND version = ?",
            (key_id, version),
        )
        with self._lock:
            self._cache.pop((key_id, version), None)
        receipt = {"key_id": key_id, "version": version, "kid": kid, "fingerprint": fp,
                   "kek_provider": info.kek_provider, "shredded_unix": now}
        receipt["receipt_sha256"] = hashlib.sha256(
            json.dumps(receipt, sort_keys=True).encode()).hexdigest()
        return receipt

    def rewrap_kek(self) -> int:
        """After rotating the KEK (e.g. OpenBao ``transit/keys/<ref>/rotate``), re-wrap every
        live version root under the newest KEK version. Roots never change, so app blobs
        need no rewrap. Returns how many rows were updated."""
        moved = 0
        rows = self.db.all(
            "SELECT v.key_id, v.version, v.wrapped, k.kek_ref FROM eg_key_versions v "
            "JOIN eg_keys k ON k.key_id = v.key_id WHERE v.wrapped <> '' ORDER BY v.key_id, v.version"
        )
        for key_id, version, wrapped, ref in rows:
            aad = _aad(key_id, version)
            rewrap = getattr(self.kek, "rewrap", None)
            fresh = rewrap(ref, wrapped, aad) if rewrap else self.kek.wrap(ref, self.kek.unwrap(ref, wrapped, aad), aad)
            if fresh != wrapped:
                self.db.execute(
                    "UPDATE eg_key_versions SET wrapped = ? WHERE key_id = ? AND version = ?",
                    (fresh, key_id, version),
                )
                moved += 1
        return moved

    # -- key material ----------------------------------------------------------------
    def _put(self, key_id: str, version: int, root: bytes) -> None:
        if self.cache_ttl > 0:
            with self._lock:
                self._cache[(key_id, version)] = (root, time.time() + self.cache_ttl)

    def _root(self, info: KeyInfo, version: int) -> bytes:
        with self._lock:
            hit = self._cache.get((info.key_id, version))
            if hit and hit[1] > time.time():
                return hit[0]
        row = self.db.one(
            "SELECT wrapped FROM eg_key_versions WHERE key_id = ? AND version = ?",
            (info.key_id, version),
        )
        if row is None:
            raise KeyNotFound(f"{info.key_id} v{version}")
        if not row[0]:
            raise KeyVersionRetired(f"{info.key_id} v{version} was shredded")
        root = self.kek.unwrap(info.kek_ref, row[0], _aad(info.key_id, version))
        self._put(info.key_id, version, root)
        return root

    def keyring(self, key_id: str, *, for_versions: tuple[int, ...] | None = None) -> tuple[KeyInfo, Keyring]:
        """Current version plus any requested older (still allowed) versions."""
        info = self._row(key_id)
        if info.state != "enabled":
            raise KeyDisabled(key_id)
        wanted = {info.current_version, *(for_versions or ())}
        keys: dict[str, bytes] = {}
        for version in sorted(wanted):
            if version < info.min_version or version > info.current_version:
                raise KeyVersionRetired(f"{key_id} v{version}")
            keys[kid_for(key_id, version)] = self._root(info, version)
        return info, Keyring(keys, kid_for(key_id, info.current_version))

    @staticmethod
    def version_of(key_id: str, blob: bytes) -> int:
        _ver, _alg, kid, *_ = parse_header(blob)
        prefix = key_id.replace("/", ".") + ".v"
        if not kid.startswith(prefix) or not kid[len(prefix):].isdigit():
            raise KeyNotFound("blob was not sealed under this key")
        return int(kid[len(prefix):])
