"""Key-encryption-key providers (EG-01).

A KEK never leaves its provider. Encryptoglyph asks the provider to wrap and unwrap
32-byte key-version roots; only the wrapped form is persisted.

* ``OpenBaoTransitKek``: production. Transit engine, one ``eg-kek-<app>`` key per app,
  AppRole (or token-file) login, AAD bound to the key id and version.
* ``LocalKek``: tests and single-node dev only. A 32-byte file KEK. Refused unless
  ``EG_ALLOW_LOCAL_KEK=1``, so production cannot silently fall back to a key on disk.
"""

from __future__ import annotations

import base64
import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Protocol

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl import bindings as sodium
from nacl.exceptions import CryptoError


class KekError(Exception):
    """The KEK provider is unreachable, sealed, or refused the request. No detail leaks."""


class KekProvider(Protocol):
    name: str

    def ref_for(self, app: str) -> str: ...

    def ensure(self, ref: str) -> None: ...

    def wrap(self, ref: str, plaintext: bytes, aad: bytes) -> str: ...

    def unwrap(self, ref: str, wrapped: str, aad: bytes) -> bytes: ...

    def health(self) -> dict[str, object]: ...


def _read_secret(path: str | None) -> str:
    if not path:
        return ""
    return Path(path).read_text().strip()


class LocalKek:
    """XChaCha20-Poly1305 under HKDF(file KEK, ref). Dev/test only."""

    name = "local"
    _PREFIX = "eglk1:"

    def __init__(self, root: bytes):
        if len(root) != 32:
            raise ValueError("local KEK must be 32 bytes")
        self._root = root

    @classmethod
    def from_env(cls) -> LocalKek:
        if os.environ.get("EG_ALLOW_LOCAL_KEK") != "1":
            raise KekError("local KEK refused: set EG_KEK_PROVIDER=openbao for production")
        path = os.environ.get("EG_LOCAL_KEK_FILE", "")
        if not path:
            raise KekError("EG_LOCAL_KEK_FILE is not set")
        p = Path(path)
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as handle:
                handle.write(base64.b64encode(os.urandom(32)).decode())
        return cls(base64.b64decode(p.read_text().strip()))

    def ref_for(self, app: str) -> str:
        return f"eg-kek-{app}"

    def ensure(self, ref: str) -> None:
        return None

    def _key(self, ref: str) -> bytes:
        info = b"encryptoglyph/local-kek/v1/" + ref.encode()
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(self._root)

    def wrap(self, ref: str, plaintext: bytes, aad: bytes) -> str:
        nonce = os.urandom(24)
        ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, self._key(ref))
        return self._PREFIX + base64.b64encode(nonce + ct).decode()

    def unwrap(self, ref: str, wrapped: str, aad: bytes) -> bytes:
        if not wrapped.startswith(self._PREFIX):
            raise KekError("wrapped key is not from the local provider")
        raw = base64.b64decode(wrapped[len(self._PREFIX):])
        try:
            return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
                raw[24:], aad, raw[:24], self._key(ref)
            )
        except CryptoError:
            raise KekError("unwrap failed") from None

    def health(self) -> dict[str, object]:
        return {"provider": "local", "ok": True, "warning": "dev-only KEK on disk"}


class OpenBaoTransitKek:
    """OpenBao transit engine. Ciphertext is stored as ``bao:<mount>:<vault:vN:...>``."""

    name = "openbao"

    def __init__(
        self,
        addr: str,
        *,
        mount: str = "transit",
        token: str = "",
        role_id: str = "",
        secret_id: str = "",
        approle_mount: str = "approle",
        timeout: float = 5.0,
        ca_file: str = "",
    ):
        if not addr:
            raise ValueError("EG_OPENBAO_ADDR is not set")
        self.addr = addr.rstrip("/")
        self.mount = mount
        self._static_token = token
        self._role_id = role_id
        self._secret_id = secret_id
        self._approle_mount = approle_mount
        self._timeout = timeout
        self._token = token
        self._token_expires = float("inf") if token else 0.0
        self._lock = threading.Lock()
        self._ctx = None
        if ca_file:
            import ssl

            self._ctx = ssl.create_default_context(cafile=ca_file)

    @classmethod
    def from_env(cls) -> OpenBaoTransitKek:
        return cls(
            os.environ.get("EG_OPENBAO_ADDR", ""),
            mount=os.environ.get("EG_OPENBAO_TRANSIT_MOUNT", "transit"),
            token=_read_secret(os.environ.get("EG_OPENBAO_TOKEN_FILE")),
            role_id=_read_secret(os.environ.get("EG_OPENBAO_ROLE_ID_FILE")),
            secret_id=_read_secret(os.environ.get("EG_OPENBAO_SECRET_ID_FILE")),
            approle_mount=os.environ.get("EG_OPENBAO_APPROLE_MOUNT", "approle"),
            ca_file=os.environ.get("EG_OPENBAO_CA_FILE", ""),
        )

    # -- transport -------------------------------------------------------------------
    def _call(self, method: str, path: str, body: dict | None, token: str | None) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.addr + "/v1/" + path, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("X-Vault-Token", token)
        try:
            with urllib.request.urlopen(req, timeout=self._timeout, context=self._ctx) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            exc.read()
            raise KekError(f"openbao {method} {path.split('/')[0]} failed: {exc.code}") from None
        except (urllib.error.URLError, TimeoutError, OSError):
            raise KekError("openbao unreachable") from None

    def _login(self) -> str:
        with self._lock:
            if self._token and time.time() < self._token_expires - 30:
                return self._token
            if not (self._role_id and self._secret_id):
                if self._static_token:
                    return self._static_token
                raise KekError("no OpenBao credentials (token file or AppRole)")
            out = self._call(
                "POST",
                f"auth/{self._approle_mount}/login",
                {"role_id": self._role_id, "secret_id": self._secret_id},
                None,
            )
            auth = out.get("auth") or {}
            self._token = auth.get("client_token", "")
            self._token_expires = time.time() + float(auth.get("lease_duration") or 600)
            if not self._token:
                raise KekError("openbao login returned no token")
            return self._token

    def _authed(self, method: str, path: str, body: dict | None = None) -> dict:
        token = self._login()
        try:
            return self._call(method, path, body, token)
        except KekError as exc:
            if "403" in str(exc) and self._role_id:
                with self._lock:
                    self._token_expires = 0.0
                return self._call(method, path, body, self._login())
            raise

    # -- provider API ----------------------------------------------------------------
    def ref_for(self, app: str) -> str:
        return f"eg-kek-{app}"

    def ensure(self, ref: str) -> None:
        try:
            self._authed("GET", f"{self.mount}/keys/{ref}")
        except KekError:
            self._authed("POST", f"{self.mount}/keys/{ref}", {"type": "chacha20-poly1305"})

    def wrap(self, ref: str, plaintext: bytes, aad: bytes) -> str:
        out = self._authed(
            "POST",
            f"{self.mount}/encrypt/{ref}",
            {
                "plaintext": base64.b64encode(plaintext).decode(),
                "associated_data": base64.b64encode(aad).decode(),
            },
        )
        ct = (out.get("data") or {}).get("ciphertext", "")
        if not ct.startswith("vault:"):
            raise KekError("openbao returned no ciphertext")
        return f"bao:{self.mount}:{ct}"

    def unwrap(self, ref: str, wrapped: str, aad: bytes) -> bytes:
        prefix = f"bao:{self.mount}:"
        if not wrapped.startswith(prefix):
            raise KekError("wrapped key is not from this OpenBao mount")
        out = self._authed(
            "POST",
            f"{self.mount}/decrypt/{ref}",
            {
                "ciphertext": wrapped[len(prefix):],
                "associated_data": base64.b64encode(aad).decode(),
            },
        )
        plain = (out.get("data") or {}).get("plaintext", "")
        if not plain:
            raise KekError("unwrap failed")
        return base64.b64decode(plain)

    def rewrap(self, ref: str, wrapped: str, aad: bytes) -> str:
        """Re-encrypt under the newest transit key version (KEK rotation, no plaintext out)."""
        prefix = f"bao:{self.mount}:"
        out = self._authed(
            "POST",
            f"{self.mount}/rewrap/{ref}",
            {
                "ciphertext": wrapped[len(prefix):],
                "associated_data": base64.b64encode(aad).decode(),
            },
        )
        return prefix + out["data"]["ciphertext"]

    def health(self) -> dict[str, object]:
        try:
            req = urllib.request.Request(self.addr + "/v1/sys/health?standbyok=true")
            with urllib.request.urlopen(req, timeout=self._timeout, context=self._ctx) as resp:
                data = json.loads(resp.read() or b"{}")
            return {"provider": "openbao", "ok": True, "sealed": data.get("sealed", False)}
        except urllib.error.HTTPError as exc:
            sealed = exc.code == 503
            return {"provider": "openbao", "ok": False, "sealed": sealed, "status": exc.code}
        except (urllib.error.URLError, TimeoutError, OSError):
            return {"provider": "openbao", "ok": False, "error": "unreachable"}


def provider_from_env() -> KekProvider:
    kind = os.environ.get("EG_KEK_PROVIDER", "openbao")
    if kind == "openbao":
        return OpenBaoTransitKek.from_env()
    if kind == "local":
        return LocalKek.from_env()
    raise KekError("EG_KEK_PROVIDER must be openbao or local")
