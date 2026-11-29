"""EG-07: scheduled rotation, batch re-wrap, min_version, and crypto-shred with receipts."""

from __future__ import annotations

import base64
import time

import pytest
from fastapi.testclient import TestClient

from eg_api.db import Database
from eg_api.http import create_app
from eg_api.kek import LocalKek
from eg_api.keystore import KeyVersionRetired
from eg_api.services import build

B = lambda raw: base64.b64encode(raw).decode()
CTX = {"table": "forge_tokens", "record_id": "1", "field": "token_enc"}


@pytest.fixture()
def env(tmp_path):
    services = build(Database(f"sqlite:///{tmp_path / 'eg.db'}"), LocalKek(bytes(32)))
    gg, _ = services.principals.issue("gitgoat", ["gitgoat/"],
                                      ["keys:create", "keys:read", "keys:rotate", "wrap", "unwrap", "rewrap"])
    client = TestClient(create_app(services))
    h = {"authorization": f"Bearer {gg}"}
    r = client.post("/v2/keys", headers=h, json={"key_id": "gitgoat/tokens", "tenant": "gitgoat",
                                                  "purpose": "tokens", "rotation_days": 90})
    assert r.status_code == 201
    return client, services, h


def _wrap(client, h, raw, ctx=CTX):
    return client.post("/v2/wrap", headers=h, json={"key_id": "gitgoat/tokens", "plaintext_b64": B(raw),
                                                    "context": ctx}).json()["ciphertext_b64"]


def test_rotate_due_only_rotates_overdue(env):
    _client, services, _h = env
    assert services.keys.due_for_rotation() == []
    later = time.time() + 91 * 86400
    assert services.keys.due_for_rotation(later) == ["gitgoat/tokens"]
    assert services.keys.rotate_due(later) == [{"key_id": "gitgoat/tokens", "current_version": 2}]
    assert services.keys.get("gitgoat/tokens").public()["rotation_overdue"] is False


def test_default_rotation_days(env, monkeypatch):
    _client, services, _h = env
    monkeypatch.setenv("EG_DEFAULT_ROTATION_DAYS", "30")
    assert services.keys.create("gitgoat/hooks", tenant="gitgoat", purpose="hooks").rotation_days == 30


def test_batch_rewrap_then_min_version_then_shred(env):
    client, services, h = env
    blobs = [_wrap(client, h, f"t{i}".encode(), {**CTX, "record_id": str(i)}) for i in range(3)]
    services.keys.rotate("gitgoat/tokens")
    items = [{"ciphertext_b64": b, "context": {**CTX, "record_id": str(i)}} for i, b in enumerate(blobs)]
    items.append({"ciphertext_b64": blobs[0], "context": {**CTX, "record_id": "9"}})  # wrong row
    r = client.post("/v2/rewrap/batch", headers=h, json={"key_id": "gitgoat/tokens", "items": items}).json()
    assert r["rewrapped"] == 3 and r["failed"] == 1
    assert all("plaintext_b64" not in x for x in r["results"])
    new = [x["ciphertext_b64"] for x in r["results"][:3]]

    services.keys.set_min_version("gitgoat/tokens", 2)
    receipt = services.keys.shred_version("gitgoat/tokens", 1)
    assert receipt["kid"] == "gitgoat.tokens.v1" and len(receipt["receipt_sha256"]) == 64
    assert services.db.one("SELECT wrapped, state FROM eg_key_versions WHERE version = 1") == ("", "shredded")
    with pytest.raises(ValueError):
        services.keys.shred_version("gitgoat/tokens", 1)
    with pytest.raises(ValueError):
        services.keys.shred_version("gitgoat/tokens", 2)  # current version is never shreddable
    # Even with min_version lowered again, a shredded version stays unreadable.
    services.db.execute("UPDATE eg_keys SET min_version = 1")
    services.keys._cache.clear()
    with pytest.raises(KeyVersionRetired):
        services.keys.keyring("gitgoat/tokens", for_versions=(1,))
    u = client.post("/v2/unwrap", headers=h, json={"key_id": "gitgoat/tokens", "ciphertext_b64": new[2],
                                                   "context": {**CTX, "record_id": "2"}}).json()
    assert base64.b64decode(u["plaintext_b64"]) == b"t2"


def test_apps_cannot_shred(env):
    client, _s, h = env
    r = client.post("/v2/keys/gitgoat/tokens/versions/1/shred", headers=h)
    assert r.status_code == 401


def test_rewrap_kek_keeps_blobs_readable(env):
    client, services, h = env
    blob = _wrap(client, h, b"keep")
    assert services.keys.rewrap_kek() == 1  # LocalKek uses a fresh nonce, so the row changes
    services.keys._cache.clear()
    u = client.post("/v2/unwrap", headers=h, json={"key_id": "gitgoat/tokens", "ciphertext_b64": blob,
                                                   "context": CTX}).json()
    assert base64.b64decode(u["plaintext_b64"]) == b"keep"
