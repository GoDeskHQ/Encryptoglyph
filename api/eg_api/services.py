"""Wiring for the persistent service (EG-01/02/03). Built from env, or injected in tests."""

from __future__ import annotations

import logging
import secrets
import time
from dataclasses import dataclass

from .audit import AuditChain, load_key
from .db import Database, database_url
from .kek import KekProvider, provider_from_env
from .keystore import KeyStore
from .operators import Operators
from .principals import Principals


@dataclass
class Services:
    db: Database
    kek: KekProvider
    keys: KeyStore
    principals: Principals
    operators: Operators
    chain: AuditChain | None = None

    def audit(self, actor: str, op: str, key_id: str | None, result: str, request_id: str = "") -> None:
        """Who, which op, which key, result. Never plaintext or key material."""
        try:
            self.db.execute(
                "INSERT INTO eg_audit (id, at_unix, actor, op, key_id, result, request_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (secrets.token_hex(12), time.time(), actor[:80], op[:40], key_id, result[:40], request_id[:64]),
            )
            if self.chain is not None:
                self.chain.append(actor, op, key_id, result, request_id)
        except Exception:  # noqa: BLE001 - audit must not break the request path
            logging.getLogger("encryptoglyph.audit").warning("audit write failed op=%s", op)


def build(db: Database, kek: KekProvider) -> Services:
    return Services(db, kek, KeyStore(db, kek), Principals(db), Operators(db), AuditChain(db, load_key()))


def services_from_env() -> Services | None:
    url = database_url()
    if not url:
        return None
    return build(Database(url), provider_from_env())
