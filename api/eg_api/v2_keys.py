"""EG-03: stable key API for apps (data keys, wrap/unwrap/rewrap, rotate) under ``/v2``.

Tenant and purpose come from the named key, never from the caller, and are bound into
every envelope's AAD together with the caller's record context. So a GitGoat blob cannot
be opened as a Portkyl blob, or moved to another row or field.

Operators (emailed-code session) manage key lifecycle but cannot decrypt app data.
"""

from __future__ import annotations

import base64
import os
import re
import secrets
import time

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from eg_crypto import DecryptError, RecordContext, decrypt, encrypt, needs_rewrap, parse_header

from .kek import KekError
from .keystore import KeyDisabled, KeyNotFound, KeyStore, KeyVersionRetired
from .v2 import _fail, request_id

_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
MAX_PLAINTEXT = 64 * 1024
OPERATOR_OPS = {"keys:create", "keys:read", "keys:rotate", "keys:disable", "keys:shred"}
MAX_BATCH = 100


class Context(BaseModel):
    """Record context bound into the AAD. Tenant and purpose come from the key."""

    table: str = Field("default", pattern=_ID.pattern)
    record_id: str = Field("-", pattern=_ID.pattern)
    field: str = Field("", pattern=r"^[A-Za-z0-9._:-]{0,64}$")
    schema_version: int = Field(1, ge=1, le=1000)


class CreateKey(BaseModel):
    key_id: str = Field(..., examples=["gitgoat/tokens"])
    tenant: str = Field(..., pattern=_ID.pattern)
    purpose: str = Field(..., pattern=_ID.pattern)
    rotation_days: int | None = Field(None, ge=1, le=3650)


class MinVersion(BaseModel):
    min_version: int = Field(..., ge=1)


class DataKeyRequest(BaseModel):
    key_id: str
    context: Context = Context()


class DataKeyDecrypt(BaseModel):
    key_id: str
    wrapped_dek: str = Field(..., description="base64 envelope from /v2/datakey")
    context: Context = Context()


class WrapRequest(BaseModel):
    key_id: str
    plaintext_b64: str = Field(..., description="base64, at most 64 KiB decoded")
    context: Context = Context()


class CiphertextRequest(BaseModel):
    key_id: str
    ciphertext_b64: str
    context: Context = Context()


class BatchItem(BaseModel):
    ciphertext_b64: str
    context: Context = Context()


class RewrapBatch(BaseModel):
    key_id: str
    items: list[BatchItem] = Field(..., min_length=1, max_length=MAX_BATCH)


class DataKey(BaseModel):
    key_id: str
    kid: str
    dek_b64: str
    wrapped_dek: str


class Wrapped(BaseModel):
    key_id: str
    kid: str
    ciphertext_b64: str


class Unwrapped(BaseModel):
    key_id: str
    kid: str
    plaintext_b64: str
    needs_rewrap: bool


class Rewrapped(BaseModel):
    key_id: str
    kid: str
    ciphertext_b64: str
    rewrapped: bool


def _b64d(value: str, limit: int) -> bytes | None:
    if not isinstance(value, str) or len(value) > limit * 2:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        return None
    return raw if len(raw) <= limit else None


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def router(get_services, principal_of, operator_of) -> APIRouter:
    api = APIRouter(tags=["keys"])

    def actor(request: Request, op: str, key_id: str):
        """Returns (actor label, error response)."""
        services = get_services()
        if services is None:
            return None, _fail(503, "key store not configured")
        p = principal_of(request)
        if p is not None:
            if not p.can(op, key_id):
                services.audit(f"app:{p.name}", op, key_id, "forbidden", request_id(request))
                return None, _fail(403, "not allowed for this key")
            return f"app:{p.name}", None
        who = operator_of(request)
        if who is not None:
            if op not in OPERATOR_OPS:
                return None, _fail(403, "operators cannot use data keys")
            return f"operator:{who}", None
        return None, _fail(401, "credentials required")

    def ctx_for(store: KeyStore, key_id: str, c: Context) -> RecordContext:
        info = store.get(key_id)
        return RecordContext(info.tenant, info.purpose, c.table, c.record_id, c.field, c.schema_version)

    def guarded(request: Request, op: str, key_id: str, fn):
        who, err = actor(request, op, key_id)
        if err is not None:
            return err
        services = get_services()
        try:
            out = fn(services)
        except KeyNotFound:
            services.audit(who, op, key_id, "not-found", request_id(request))
            return _fail(404, "key not found")
        except KeyDisabled:
            services.audit(who, op, key_id, "disabled", request_id(request))
            return _fail(409, "key disabled")
        except KeyVersionRetired:
            services.audit(who, op, key_id, "retired-version", request_id(request))
            return _fail(409, "sealed under a retired key version; rewrap needed")
        except (DecryptError, ValueError) as exc:
            services.audit(who, op, key_id, "bad-input", request_id(request))
            message = "decryption failed" if isinstance(exc, DecryptError) else str(exc)
            return _fail(400, message)
        except FileExistsError:
            return _fail(409, "key already exists")
        except KekError:
            services.audit(who, op, key_id, "kek-unavailable", request_id(request))
            return _fail(503, "key custody unavailable")
        services.audit(who, op, key_id, "ok", request_id(request))
        return out

    def open_blob(store: KeyStore, key_id: str, ctx: RecordContext, blob: bytes):
        version = store.version_of(key_id, blob)
        info, ring = store.keyring(key_id, for_versions=(version,))
        return info, ring, decrypt(ring, ctx, blob)

    # -- lifecycle -------------------------------------------------------------------
    @api.post("/keys", status_code=201)
    def create_key(request: Request, body: CreateKey):
        def run(s):
            info = s.keys.create(body.key_id, tenant=body.tenant, purpose=body.purpose,
                                 rotation_days=body.rotation_days)
            return JSONResponse(info.public(), status_code=201)
        return guarded(request, "keys:create", body.key_id, run)

    @api.get("/keys")
    def list_keys(request: Request):
        services = get_services()
        if services is None:
            return _fail(503, "key store not configured")
        p = principal_of(request)
        if p is not None and "keys:read" in p.ops:
            return JSONResponse({"keys": services.keys.list(p.key_prefixes)})
        if operator_of(request) is not None:
            return JSONResponse({"keys": services.keys.list()})
        return _fail(401, "credentials required")

    @api.get("/keys/{app}/{name}")
    def get_key(request: Request, app: str, name: str):
        key_id = f"{app}/{name}"
        return guarded(request, "keys:read", key_id, lambda s: JSONResponse(s.keys.get(key_id).public()))

    @api.post("/keys/{app}/{name}/rotate")
    def rotate_key(request: Request, app: str, name: str):
        key_id = f"{app}/{name}"
        return guarded(request, "keys:rotate", key_id, lambda s: JSONResponse(s.keys.rotate(key_id).public()))

    @api.post("/keys/{app}/{name}/min-version")
    def set_min_version(request: Request, app: str, name: str, body: MinVersion):
        key_id = f"{app}/{name}"
        return guarded(request, "keys:rotate", key_id,
                       lambda s: JSONResponse(s.keys.set_min_version(key_id, body.min_version).public()))

    @api.post("/keys/{app}/{name}/disable")
    def disable_key(request: Request, app: str, name: str):
        key_id = f"{app}/{name}"
        return guarded(request, "keys:disable", key_id,
                       lambda s: JSONResponse(s.keys.set_state(key_id, "disabled").public()))

    @api.post("/keys/{app}/{name}/enable")
    def enable_key(request: Request, app: str, name: str):
        key_id = f"{app}/{name}"
        if operator_of(request) is None:
            return _fail(401, "operator sign-in required")
        return guarded(request, "keys:disable", key_id,
                       lambda s: JSONResponse(s.keys.set_state(key_id, "enabled").public()))

    # -- data keys (local envelope encryption in the app) ----------------------------
    @api.post("/datakey", response_model=DataKey)
    def new_datakey(request: Request, body: DataKeyRequest):
        def run(s):
            ctx = ctx_for(s.keys, body.key_id, body.context)
            info, ring = s.keys.keyring(body.key_id)
            dek = os.urandom(32)
            wrapped = encrypt(ring, ctx, dek)
            return {"key_id": info.key_id, "kid": ring.current, "dek_b64": _b64e(dek),
                    "wrapped_dek": _b64e(wrapped)}
        return guarded(request, "datakey", body.key_id, run)

    @api.post("/datakey/decrypt", response_model=DataKey)
    def decrypt_datakey(request: Request, body: DataKeyDecrypt):
        def run(s):
            blob = _b64d(body.wrapped_dek, 4096)
            if blob is None:
                raise ValueError("wrapped_dek must be base64")
            ctx = ctx_for(s.keys, body.key_id, body.context)
            _info, _ring, dek = open_blob(s.keys, body.key_id, ctx, blob)
            kid = parse_header(blob)[2]
            return {"key_id": body.key_id, "kid": kid, "dek_b64": _b64e(dek),
                    "wrapped_dek": body.wrapped_dek}
        return guarded(request, "datakey", body.key_id, run)

    # -- direct wrap/unwrap for small secrets ----------------------------------------
    @api.post("/wrap", response_model=Wrapped)
    def wrap(request: Request, body: WrapRequest):
        def run(s):
            plain = _b64d(body.plaintext_b64, MAX_PLAINTEXT)
            if plain is None:
                raise ValueError("plaintext_b64 must be base64, at most 64 KiB")
            ctx = ctx_for(s.keys, body.key_id, body.context)
            _info, ring = s.keys.keyring(body.key_id)
            return {"key_id": body.key_id, "kid": ring.current,
                    "ciphertext_b64": _b64e(encrypt(ring, ctx, plain))}
        return guarded(request, "wrap", body.key_id, run)

    @api.post("/unwrap", response_model=Unwrapped)
    def unwrap(request: Request, body: CiphertextRequest):
        def run(s):
            blob = _b64d(body.ciphertext_b64, MAX_PLAINTEXT + 512)
            if blob is None:
                raise ValueError("ciphertext_b64 must be base64")
            ctx = ctx_for(s.keys, body.key_id, body.context)
            _info, ring, plain = open_blob(s.keys, body.key_id, ctx, blob)
            return {"key_id": body.key_id, "kid": parse_header(blob)[2],
                    "plaintext_b64": _b64e(plain), "needs_rewrap": needs_rewrap(ring, blob)}
        return guarded(request, "unwrap", body.key_id, run)

    @api.post("/rewrap", response_model=Rewrapped)
    def rewrap_blob(request: Request, body: CiphertextRequest):
        """Re-seal under the current version without returning plaintext."""
        def run(s):
            blob = _b64d(body.ciphertext_b64, MAX_PLAINTEXT + 512)
            if blob is None:
                raise ValueError("ciphertext_b64 must be base64")
            ctx = ctx_for(s.keys, body.key_id, body.context)
            _info, ring, plain = open_blob(s.keys, body.key_id, ctx, blob)
            if not needs_rewrap(ring, blob):
                return {"key_id": body.key_id, "kid": ring.current,
                        "ciphertext_b64": body.ciphertext_b64, "rewrapped": False}
            return {"key_id": body.key_id, "kid": ring.current,
                    "ciphertext_b64": _b64e(encrypt(ring, ctx, plain)), "rewrapped": True}
        return guarded(request, "rewrap", body.key_id, run)

    # -- audit (EG-08): operators read the chain; anyone authenticated reads the head ----
    @api.get("/audit")
    def audit_rows(request: Request, after: int = 0, limit: int = 500):
        services = get_services()
        if services is None or services.chain is None:
            return _fail(503, "key store not configured")
        if operator_of(request) is None:
            return _fail(401, "operator sign-in required")
        return JSONResponse({"head": services.chain.head(), "rows": services.chain.rows(after, limit)})

    @api.get("/audit/head")
    def audit_head(request: Request):
        services = get_services()
        if services is None or services.chain is None:
            return _fail(503, "key store not configured")
        if principal_of(request) is None and operator_of(request) is None:
            return _fail(401, "credentials required")
        return JSONResponse(services.chain.head())

    @api.post("/rewrap/batch")
    def rewrap_batch(request: Request, body: RewrapBatch):
        """EG-07: re-seal up to 100 blobs per call for an app's background re-wrap job.

        Each item succeeds or fails on its own; no plaintext is returned.
        """
        def run(s):
            results = []
            for item in body.items:
                blob = _b64d(item.ciphertext_b64, MAX_PLAINTEXT + 512)
                if blob is None:
                    results.append({"ok": False, "error": "ciphertext_b64 must be base64"})
                    continue
                try:
                    ctx = ctx_for(s.keys, body.key_id, item.context)
                    _info, ring, plain = open_blob(s.keys, body.key_id, ctx, blob)
                except KeyVersionRetired:
                    results.append({"ok": False, "error": "retired key version"})
                    continue
                except (DecryptError, ValueError, KeyNotFound):
                    results.append({"ok": False, "error": "decryption failed"})
                    continue
                if needs_rewrap(ring, blob):
                    results.append({"ok": True, "rewrapped": True, "kid": ring.current,
                                    "ciphertext_b64": _b64e(encrypt(ring, ctx, plain))})
                else:
                    results.append({"ok": True, "rewrapped": False, "kid": ring.current,
                                    "ciphertext_b64": item.ciphertext_b64})
            done = sum(1 for r in results if r.get("rewrapped"))
            return {"key_id": body.key_id, "rewrapped": done,
                    "failed": sum(1 for r in results if not r["ok"]), "results": results}
        return guarded(request, "rewrap", body.key_id, run)

    @api.post("/keys/{app}/{name}/versions/{version}/shred")
    def shred_version(request: Request, app: str, name: str, version: int):
        """EG-07 + EG-11 dual control: one operator requests, a DIFFERENT operator approves
        within 24 h by calling the same URL with ``?approve=<request id>``. Returns a receipt."""
        key_id = f"{app}/{name}"
        who = operator_of(request)
        if who is None:
            return _fail(401, "operator sign-in required")
        services = get_services()
        target = f"{key_id}#v{version}"
        approve = request.query_params.get("approve", "")
        if not approve:
            rid = secrets.token_hex(12)
            services.db.execute(
                "INSERT INTO eg_approvals (id, action, target, requested_by, requested_unix) VALUES (?, ?, ?, ?, ?)",
                (rid, "keys:shred", target, who, time.time()),
            )
            services.audit(f"operator:{who}", "shred-request", key_id, f"v{version}", request_id(request))
            return JSONResponse({"pending": True, "approval_id": rid,
                                 "note": "a second operator must approve within 24 h"}, status_code=202)
        row = services.db.one(
            "SELECT requested_by, requested_unix, approved_by FROM eg_approvals "
            "WHERE id = ? AND action = 'keys:shred' AND target = ?", (approve, target))
        if row is None or row[2] or row[1] < time.time() - 86400:
            return _fail(404, "no open approval for this version")
        if row[0] == who:
            services.audit(f"operator:{who}", "shred-approve", key_id, "same-operator", request_id(request))
            return _fail(403, "the approving operator must differ from the requester")
        services.db.execute("UPDATE eg_approvals SET approved_by = ?, approved_unix = ? WHERE id = ?",
                            (who, time.time(), approve))
        return guarded(request, "keys:shred", key_id,
                       lambda s: JSONResponse({**s.keys.shred_version(key_id, version),
                                               "requested_by": row[0], "approved_by": who}))

    return api
