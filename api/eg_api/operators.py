"""Operator sign-in with an emailed 6-digit code (EG-02).

GoDesk rule: never authenticator apps or TOTP. The only second factor is a one-time
code mailed to an allow-listed operator address. Codes expire after 10 minutes, allow
5 attempts, and one send per 60 seconds per address. Unknown addresses get the same
response as known ones (no enumeration). Sessions are random 32-byte tokens; only
their SHA-256 is stored.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import time

from . import mailer
from .db import Database

CODE_TTL = 600
MAX_ATTEMPTS = 5
RESEND_AFTER = 60
_EMAIL = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")


def _norm(email: str) -> str:
    return (email or "").strip().lower()


def _session_hash(token: str) -> str:
    return hashlib.sha256(b"encryptoglyph/operator-session/v1|" + token.encode()).hexdigest()


class Operators:
    def __init__(self, db: Database, *, pepper: bytes | None = None):
        self.db = db
        self._pepper = pepper or secrets.token_bytes(32)
        self.session_ttl = int(os.environ.get("EG_OPERATOR_SESSION_TTL", str(8 * 3600)))
        self.sender = os.environ.get("EG_MAIL_FROM", "Encryptoglyph <donotreply@godesk.io>")

    def _code_hash(self, email: str, code: str) -> str:
        return hmac.new(self._pepper, f"{email}|{code}".encode(), hashlib.sha256).hexdigest()

    def allowed(self, email: str) -> bool:
        email = _norm(email)
        env = {_norm(e) for e in os.environ.get("EG_OPERATOR_EMAILS", "").split(",") if e.strip()}
        if email in env:
            return True
        return self.db.one("SELECT 1 FROM eg_operators WHERE email = ?", (email,)) is not None

    def add(self, email: str) -> None:
        email = _norm(email)
        if not _EMAIL.fullmatch(email):
            raise ValueError("invalid email")
        if not self.db.one("SELECT 1 FROM eg_operators WHERE email = ?", (email,)):
            self.db.execute(
                "INSERT INTO eg_operators (email, created_unix) VALUES (?, ?)", (email, time.time())
            )

    def request_code(self, email: str) -> str:
        """Returns 'sent', 'throttled' or 'ignored'. Callers show one generic message."""
        email = _norm(email)
        if not _EMAIL.fullmatch(email) or not self.allowed(email):
            return "ignored"
        now = time.time()
        row = self.db.one("SELECT sent_unix FROM eg_login_codes WHERE email = ?", (email,))
        if row and now - row[0] < RESEND_AFTER:
            return "throttled"
        code = f"{secrets.randbelow(1_000_000):06d}"
        self.db.execute("DELETE FROM eg_login_codes WHERE email = ?", (email,))
        self.db.execute(
            "INSERT INTO eg_login_codes (email, code_hash, expires_unix, attempts, sent_unix) "
            "VALUES (?, ?, ?, 0, ?)",
            (email, self._code_hash(email, code), now + CODE_TTL, now),
        )
        mailer.send(mailer.build_code_message(self.sender, email, code, CODE_TTL // 60))
        return "sent"

    def verify(self, email: str, code: str) -> tuple[str, float] | None:
        email = _norm(email)
        code = (code or "").strip()
        row = self.db.one(
            "SELECT code_hash, expires_unix, attempts FROM eg_login_codes WHERE email = ?", (email,)
        )
        if row is None or not re.fullmatch(r"\d{6}", code):
            return None
        code_hash, expires, attempts = row
        if expires < time.time() or attempts >= MAX_ATTEMPTS:
            self.db.execute("DELETE FROM eg_login_codes WHERE email = ?", (email,))
            return None
        if not hmac.compare_digest(code_hash, self._code_hash(email, code)):
            self.db.execute(
                "UPDATE eg_login_codes SET attempts = attempts + 1 WHERE email = ?", (email,)
            )
            return None
        self.db.execute("DELETE FROM eg_login_codes WHERE email = ?", (email,))
        token = secrets.token_urlsafe(32)
        expires_at = time.time() + self.session_ttl
        self.db.execute(
            "INSERT INTO eg_operator_sessions (token_hash, email, expires_unix) VALUES (?, ?, ?)",
            (_session_hash(token), email, expires_at),
        )
        return token, expires_at

    def resolve(self, token: str) -> str | None:
        if not token or len(token) > 128:
            return None
        row = self.db.one(
            "SELECT email, expires_unix FROM eg_operator_sessions WHERE token_hash = ?",
            (_session_hash(token),),
        )
        if row is None:
            return None
        if row[1] < time.time():
            self.db.execute(
                "DELETE FROM eg_operator_sessions WHERE token_hash = ?", (_session_hash(token),)
            )
            return None
        return row[0]

    def logout(self, token: str) -> None:
        self.db.execute("DELETE FROM eg_operator_sessions WHERE token_hash = ?", (_session_hash(token),))
