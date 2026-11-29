"""EG-03: the /v2 key API, scoped per app, with a committed OpenAPI document."""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from eg_api.db import Database
from eg_api.http import create_app
from eg_api.kek import LocalKek
from eg_api.services import build

B = lambda raw: base64.b64encode(raw).decode()


@pytest.fixture()
def env(tmp_path):
    services = build(Database(f"sqlite:///{tmp_path / 'eg.db'}"), LocalKek(bytes(32)))
    gg, _ = services.principals.issue("gitgoat", ["gitgoat/"],
                                      ["keys:create", "keys:read", "keys:rotate", "datakey", "wrap",
                                       "unwrap", "rewrap"])
    pk, _ = services.principals.issue("portkyl", ["portkyl/"])
    client = TestClient(create_app(services))
    return client, services, {"authorization": f"Bearer {gg}"}, {"authorization": f"Bearer {pk}"}


def _key(client, h, key_id="gitgoat/tokens"):
    r = client.post("/v2/keys", headers=h, json={"key_id": key_id, "tenant": "gitgoat", "purpose": "tokens"})
    assert r.status_code == 201, r.text
    return r.json()


def test_wrap_unwrap_rotate_rewrap(env):
    client, _s, gg, _pk = env
    _key(client, gg)
    ctx = {"table": "forge_tokens", "record_id": "42", "field": "token_enc"}
    w = client.post("/v2/wrap", headers=gg, json={"key_id": "gitgoat/tokens", "plaintext_b64": B(b"ghp_x"),
                                                  "context": ctx}).json()
    assert w["kid"] == "gitgoat.tokens.v1"
    u = client.post("/v2/unwrap", headers=gg, json={"key_id": "gitgoat/tokens",
                                                    "ciphertext_b64": w["ciphertext_b64"], "context": ctx}).json()
    assert base64.b64decode(u["plaintext_b64"]) == b"ghp_x" and u["needs_rewrap"] is False
    assert client.post("/v2/keys/gitgoat/tokens/rotate", headers=gg).json()["current_version"] == 2
    u2 = client.post("/v2/unwrap", headers=gg, json={"key_id": "gitgoat/tokens",
                                                     "ciphertext_b64": w["ciphertext_b64"], "context": ctx}).json()
    assert u2["needs_rewrap"] is True
    rw = client.post("/v2/rewrap", headers=gg, json={"key_id": "gitgoat/tokens",
                                                     "ciphertext_b64": w["ciphertext_b64"], "context": ctx}).json()
    assert rw["rewrapped"] is True and rw["kid"] == "gitgoat.tokens.v2"
    assert "plaintext_b64" not in rw
    # After min_version=2 the v1 blob is refused; the rewrapped one opens.
    assert client.post("/v2/keys/gitgoat/tokens/min-version", headers=gg, json={"min_version": 2}).status_code == 200
    old = client.post("/v2/unwrap", headers=gg, json={"key_id": "gitgoat/tokens",
                                                      "ciphertext_b64": w["ciphertext_b64"], "context": ctx})
    assert old.status_code == 409
    new = client.post("/v2/unwrap", headers=gg, json={"key_id": "gitgoat/tokens",
                                                      "ciphertext_b64": rw["ciphertext_b64"], "context": ctx})
    assert base64.b64decode(new.json()["plaintext_b64"]) == b"ghp_x"


def test_context_binding(env):
    client, _s, gg, _pk = env
    _key(client, gg)
    w = client.post("/v2/wrap", headers=gg, json={"key_id": "gitgoat/tokens", "plaintext_b64": B(b"s"),
                                                  "context": {"table": "t", "record_id": "1"}}).json()
    moved = client.post("/v2/unwrap", headers=gg, json={"key_id": "gitgoat/tokens",
                                                        "ciphertext_b64": w["ciphertext_b64"],
                                                        "context": {"table": "t", "record_id": "2"}})
    assert moved.status_code == 400 and moved.json()["error"] == "decryption failed"


def test_datakey_roundtrip(env):
    client, _s, gg, _pk = env
    _key(client, gg)
    dk = client.post("/v2/datakey", headers=gg, json={"key_id": "gitgoat/tokens"}).json()
    assert len(base64.b64decode(dk["dek_b64"])) == 32
    again = client.post("/v2/datakey/decrypt", headers=gg,
                        json={"key_id": "gitgoat/tokens", "wrapped_dek": dk["wrapped_dek"]}).json()
    assert again["dek_b64"] == dk["dek_b64"]


def test_apps_cannot_touch_each_others_keys(env):
    client, _s, gg, pk = env
    _key(client, gg)
    w = client.post("/v2/wrap", headers=gg, json={"key_id": "gitgoat/tokens", "plaintext_b64": B(b"s")}).json()
    for path, body in (
        ("/v2/unwrap", {"key_id": "gitgoat/tokens", "ciphertext_b64": w["ciphertext_b64"]}),
        ("/v2/wrap", {"key_id": "gitgoat/tokens", "plaintext_b64": B(b"x")}),
        ("/v2/datakey", {"key_id": "gitgoat/tokens"}),
        ("/v2/keys", {"key_id": "gitgoat/evil", "tenant": "t", "purpose": "p"}),
    ):
        assert client.post(path, headers=pk, json=body).status_code == 403
    # A gitgoat blob presented under a portkyl key id is not a portkyl blob.
    client.post("/v2/keys", headers=pk, json={"key_id": "portkyl/seal", "tenant": "portkyl", "purpose": "seal"})
    cross = client.post("/v2/unwrap", headers=pk, json={"key_id": "portkyl/seal", "ciphertext_b64": w["ciphertext_b64"]})
    assert cross.status_code == 404
    assert client.get("/v2/keys", headers=pk).json()["keys"][0]["key_id"] == "portkyl/seal"


def test_unauthenticated_and_disabled(env):
    client, services, gg, _pk = env
    _key(client, gg)
    assert client.post("/v2/wrap", json={"key_id": "gitgoat/tokens", "plaintext_b64": B(b"s")}).status_code == 401
    services.keys.set_state("gitgoat/tokens", "disabled")
    assert client.post("/v2/wrap", headers=gg, json={"key_id": "gitgoat/tokens",
                                                     "plaintext_b64": B(b"s")}).status_code == 409


def test_operator_manages_but_cannot_decrypt(env, tmp_path, monkeypatch):
    client, services, gg, _pk = env
    _key(client, gg)
    services.operators.add("ops@godesk.io")
    monkeypatch.setenv("EG_MAIL_OUTBOX_DIR", str(tmp_path / "out"))
    services.operators.request_code("ops@godesk.io")
    import email
    import re
    msg = email.message_from_bytes(max((tmp_path / "out").glob("*.eml")).read_bytes())
    code = re.search(r"code: (\d{6})", msg["Subject"]).group(1)
    tok, _exp = services.operators.verify("ops@godesk.io", code)
    op = {"x-eg-operator": tok}
    assert client.post("/v2/keys/gitgoat/tokens/rotate", headers=op).status_code == 200
    assert client.post("/v2/datakey", headers=op, json={"key_id": "gitgoat/tokens"}).status_code == 403
    assert client.post("/v2/keys/gitgoat/tokens/disable", headers=op).json()["state"] == "disabled"
    assert client.post("/v2/keys/gitgoat/tokens/enable", headers=op).json()["state"] == "enabled"
    assert client.get("/v2/openapi.json", headers=op).status_code == 200


def test_audit_rows_have_no_plaintext(env):
    client, services, gg, _pk = env
    _key(client, gg)
    client.post("/v2/wrap", headers=gg, json={"key_id": "gitgoat/tokens", "plaintext_b64": B(b"super-secret")})
    rows = services.db.all("SELECT actor, op, key_id, result FROM eg_audit")
    assert ("app:gitgoat", "wrap", "gitgoat/tokens", "ok") in rows
    assert "super-secret" not in json.dumps(rows)


def test_openapi_is_committed_and_private(env):
    from eg_api.openapi import v2_schema

    client, _s, gg, _pk = env
    committed = json.loads((Path(__file__).parents[1] / "openapi" / "encryptoglyph-v2.json").read_text())
    assert committed == json.loads(json.dumps(v2_schema(), sort_keys=True)), (
        "regenerate: python -m eg_api.openapi > openapi/encryptoglyph-v2.json")
    assert client.get("/v2/openapi.json").status_code == 401
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/v2/openapi.json", headers=gg).status_code == 200
