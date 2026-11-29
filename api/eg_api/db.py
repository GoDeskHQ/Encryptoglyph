"""Tiny SQL layer for the persistent key store (EG-01).

Two backends with one schema: Postgres (production, ``postgresql://``) and SQLite
(``sqlite:///path`` for tests, CI and single-node dev). Statements use ``?``
placeholders and are rewritten for psycopg. No key material is ever stored here in
plaintext: only KEK-wrapped key versions, metadata and hashes.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS eg_keys (
        key_id TEXT PRIMARY KEY,
        app TEXT NOT NULL,
        tenant TEXT NOT NULL,
        purpose TEXT NOT NULL,
        current_version INTEGER NOT NULL,
        min_version INTEGER NOT NULL DEFAULT 1,
        state TEXT NOT NULL DEFAULT 'enabled',
        kek_provider TEXT NOT NULL,
        kek_ref TEXT NOT NULL,
        rotation_days INTEGER,
        created_unix DOUBLE PRECISION NOT NULL,
        rotated_unix DOUBLE PRECISION
    )""",
    """CREATE TABLE IF NOT EXISTS eg_key_versions (
        key_id TEXT NOT NULL REFERENCES eg_keys(key_id),
        version INTEGER NOT NULL,
        kid TEXT NOT NULL UNIQUE,
        wrapped TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'active',
        created_unix DOUBLE PRECISION NOT NULL,
        PRIMARY KEY (key_id, version)
    )""",
    """CREATE TABLE IF NOT EXISTS eg_audit (
        id TEXT PRIMARY KEY,
        at_unix DOUBLE PRECISION NOT NULL,
        actor TEXT NOT NULL,
        op TEXT NOT NULL,
        key_id TEXT,
        result TEXT NOT NULL,
        request_id TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS eg_audit_chain (
        seq INTEGER PRIMARY KEY,
        at_unix DOUBLE PRECISION NOT NULL,
        actor TEXT NOT NULL,
        op TEXT NOT NULL,
        key_id TEXT,
        result TEXT NOT NULL,
        request_id TEXT,
        prev TEXT NOT NULL,
        mac TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS eg_approvals (
        id TEXT PRIMARY KEY,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        requested_by TEXT NOT NULL,
        requested_unix DOUBLE PRECISION NOT NULL,
        approved_by TEXT,
        approved_unix DOUBLE PRECISION
    )""",
    """CREATE TABLE IF NOT EXISTS eg_principals (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        token_hash TEXT NOT NULL UNIQUE,
        key_prefixes TEXT NOT NULL,
        ops TEXT NOT NULL,
        state TEXT NOT NULL DEFAULT 'enabled',
        created_unix DOUBLE PRECISION NOT NULL,
        last_used_unix DOUBLE PRECISION
    )""",
    """CREATE TABLE IF NOT EXISTS eg_operators (
        email TEXT PRIMARY KEY,
        created_unix DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS eg_login_codes (
        email TEXT PRIMARY KEY,
        code_hash TEXT NOT NULL,
        expires_unix DOUBLE PRECISION NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0,
        sent_unix DOUBLE PRECISION NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS eg_operator_sessions (
        token_hash TEXT PRIMARY KEY,
        email TEXT NOT NULL,
        expires_unix DOUBLE PRECISION NOT NULL
    )""",
]


def database_url() -> str:
    path = os.environ.get("EG_DATABASE_URL_FILE")
    if path:
        return Path(path).read_text().strip()
    return os.environ.get("EG_DATABASE_URL", "")


class Database:
    def __init__(self, url: str):
        if not url:
            raise ValueError("EG_DATABASE_URL is not set")
        self.url = url
        self._lock = threading.RLock()
        if url.startswith("sqlite:///") or url == "sqlite://:memory:":
            self.kind = "sqlite"
            target = ":memory:" if url.endswith(":memory:") else url[len("sqlite:///"):]
            self._conn = sqlite3.connect(target, check_same_thread=False, isolation_level=None)
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute("PRAGMA journal_mode=WAL") if target != ":memory:" else None
        elif url.startswith(("postgresql://", "postgres://")):
            import psycopg  # imported lazily so the library stays dependency-light

            self.kind = "postgres"
            self._conn = psycopg.connect(url, autocommit=True)
        else:
            raise ValueError("unsupported database url scheme")
        self.migrate()

    def _sql(self, sql: str) -> str:
        return sql.replace("%", "%%").replace("?", "%s") if self.kind == "postgres" else sql

    def migrate(self) -> None:
        with self._lock:
            for stmt in SCHEMA:
                self._conn.execute(stmt)

    def execute(self, sql: str, params: tuple = ()) -> int:
        with self._lock:
            cur = self._conn.execute(self._sql(sql), params)
            return cur.rowcount

    def one(self, sql: str, params: tuple = ()):
        with self._lock:
            return self._conn.execute(self._sql(sql), params).fetchone()

    def all(self, sql: str, params: tuple = ()) -> list:
        with self._lock:
            return list(self._conn.execute(self._sql(sql), params).fetchall())

    @contextmanager
    def transaction(self):
        with self._lock:
            if self.kind == "sqlite":
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    yield self
                except BaseException:
                    self._conn.execute("ROLLBACK")
                    raise
                self._conn.execute("COMMIT")
            else:
                with self._conn.transaction():
                    yield self

    def ping(self) -> bool:
        try:
            self.one("SELECT 1")
            return True
        except Exception:  # noqa: BLE001 - health only
            return False

    def close(self) -> None:
        with self._lock:
            self._conn.close()
