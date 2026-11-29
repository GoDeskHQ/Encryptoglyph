"""Client for the Encryptoglyph ``/v2`` service (stdlib only).

    eg = ServiceClient(os.environ["EG_URL"], token_file="/run/secrets/eg_token")
    dk = eg.datakey("gitgoat/tokens", table="forge_tokens")
    # encrypt locally with dk.dek, store dk.wrapped_dek next to the data
    dek = eg.decrypt_datakey("gitgoat/tokens", dk.wrapped_dek, table="forge_tokens")

Unwrapped data keys are cached in memory (``dek_cache_ttl``, default 300 s) so a short
service outage does not take the app down.
"""

from __future__ import annotations

import base64
import json
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path


class ServiceError(Exception):
    def __init__(self, status: int, error: str):
        super().__init__(f"{status}: {error}")
        self.status = status
        self.error = error


@dataclass(frozen=True)
class DataKey:
    key_id: str
    kid: str
    dek: bytes
    wrapped_dek: str


class ServiceClient:
    def __init__(self, base_url: str, token: str = "", *, token_file: str = "",
                 timeout: float = 5.0, dek_cache_ttl: float = 300.0, dek_cache_max_uses: int = 100_000):
        if token_file:
            token = Path(token_file).read_text().strip()
        if not token.startswith("egs_"):
            raise ValueError("service token must start with egs_")
        self.base = base_url.rstrip("/")
        self._token = token
        self.timeout = timeout
        self.ttl = dek_cache_ttl
        # EG-13: like the AWS Encryption SDK caching CMM, a cached DEK is also dropped after
        # this many cache hits, so one unwrap cannot serve unbounded traffic.
        self.max_uses = dek_cache_max_uses
        self._cache: dict[tuple, list] = {}
        self._lock = threading.Lock()

    def _call(self, method: str, path: str, body: dict | None = None) -> dict:
        req = urllib.request.Request(
            self.base + path,
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            try:
                err = json.loads(exc.read()).get("error", "error")
            except ValueError:
                err = "error"
            raise ServiceError(exc.code, str(err)) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise ServiceError(0, "encryptoglyph unreachable") from None

    @staticmethod
    def _ctx(table: str, record_id: str, field: str, schema_version: int) -> dict:
        return {"table": table, "record_id": record_id, "field": field, "schema_version": schema_version}

    def whoami(self) -> dict:
        return self._call("GET", "/v2/whoami")

    def create_key(self, key_id: str, tenant: str, purpose: str, rotation_days: int | None = None) -> dict:
        return self._call("POST", "/v2/keys", {"key_id": key_id, "tenant": tenant, "purpose": purpose,
                                               "rotation_days": rotation_days})

    def ensure_key(self, key_id: str, tenant: str, purpose: str, rotation_days: int | None = None) -> dict:
        try:
            return self.get_key(key_id)
        except ServiceError as exc:
            if exc.status != 404:
                raise
        try:
            return self.create_key(key_id, tenant, purpose, rotation_days)
        except ServiceError as exc:
            if exc.status == 409:
                return self.get_key(key_id)
            raise

    def get_key(self, key_id: str) -> dict:
        return self._call("GET", f"/v2/keys/{key_id}")

    def rotate(self, key_id: str) -> dict:
        return self._call("POST", f"/v2/keys/{key_id}/rotate")

    def datakey(self, key_id: str, table: str = "default", record_id: str = "-", field: str = "",
                schema_version: int = 1) -> DataKey:
        out = self._call("POST", "/v2/datakey", {"key_id": key_id,
                                                 "context": self._ctx(table, record_id, field, schema_version)})
        dek = base64.b64decode(out["dek_b64"])
        self._remember((key_id, out["wrapped_dek"], table, record_id, field, schema_version), dek)
        return DataKey(out["key_id"], out["kid"], dek, out["wrapped_dek"])

    def decrypt_datakey(self, key_id: str, wrapped_dek: str, table: str = "default", record_id: str = "-",
                        field: str = "", schema_version: int = 1) -> bytes:
        cache_key = (key_id, wrapped_dek, table, record_id, field, schema_version)
        with self._lock:
            hit = self._cache.get(cache_key)
            if hit and hit[1] > time.time() and (self.max_uses <= 0 or hit[2] < self.max_uses):
                hit[2] += 1
                return hit[0]
            self._cache.pop(cache_key, None)
        out = self._call("POST", "/v2/datakey/decrypt", {
            "key_id": key_id, "wrapped_dek": wrapped_dek,
            "context": self._ctx(table, record_id, field, schema_version)})
        dek = base64.b64decode(out["dek_b64"])
        self._remember(cache_key, dek)
        return dek

    def _remember(self, cache_key: tuple, dek: bytes) -> None:
        if self.ttl > 0:
            with self._lock:
                self._cache[cache_key] = [dek, time.time() + self.ttl, 0]

    def wrap(self, key_id: str, plaintext: bytes, table: str = "default", record_id: str = "-",
             field: str = "", schema_version: int = 1) -> str:
        return self._call("POST", "/v2/wrap", {
            "key_id": key_id, "plaintext_b64": base64.b64encode(plaintext).decode(),
            "context": self._ctx(table, record_id, field, schema_version)})["ciphertext_b64"]

    def unwrap(self, key_id: str, ciphertext_b64: str, table: str = "default", record_id: str = "-",
               field: str = "", schema_version: int = 1) -> tuple[bytes, bool]:
        out = self._call("POST", "/v2/unwrap", {
            "key_id": key_id, "ciphertext_b64": ciphertext_b64,
            "context": self._ctx(table, record_id, field, schema_version)})
        return base64.b64decode(out["plaintext_b64"]), bool(out["needs_rewrap"])

    def rewrap(self, key_id: str, ciphertext_b64: str, table: str = "default", record_id: str = "-",
               field: str = "", schema_version: int = 1) -> tuple[str, bool]:
        out = self._call("POST", "/v2/rewrap", {
            "key_id": key_id, "ciphertext_b64": ciphertext_b64,
            "context": self._ctx(table, record_id, field, schema_version)})
        return out["ciphertext_b64"], bool(out["rewrapped"])
