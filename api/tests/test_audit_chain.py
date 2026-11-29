"""EG-08: hash-chained HMAC audit log, GET /v2/audit, offline verify."""

from __future__ import annotations

import base64
import json

import pytest
from fastapi.testclient import TestClient

from eg_api import audit as audit_mod
from eg_api.audit import AuditChain, verify_chain
from eg_api.db import Database
from eg_api.http import create_app
from eg_api.kek import LocalKek
from eg_api.services import build

KEY = bytes(range(32))


@pytest.fixture()
def env(tmp_path):
    services = build(Database(f"sqlite:///{tmp_path / 'eg.db'}"), LocalKek(bytes(32)))
    services.chain = AuditChain(services.db, KEY)
    gg, _ = services.principals.issue("gitgoat", ["gitgoat/"])
    return TestClient(create_app(services)), services, {"authorization": f"Bearer {gg}"}


def test_every_key_op_is_chained_without_plaintext(env):
    client, services, h = env
    client.post("/v2/keys", headers=h, json={"key_id": "gitgoat/tokens", "tenant": "gitgoat", "purpose": "t"})
    client.post("/v2/wrap", headers=h, json={"key_id": "gitgoat/tokens",
                                             "plaintext_b64": base64.b64encode(b"very-secret").decode()})
    client.post("/v2/wrap", headers=h, json={"key_id": "portkyl/seal", "plaintext_b64": "eA=="})
    rows = services.chain.rows()
    assert [(r["op"], r["result"]) for r in rows] == [("keys:create", "ok"), ("wrap", "ok"), ("wrap", "forbidden")]
    assert "very-secret" not in json.dumps(rows)
    assert verify_chain(rows, KEY) == (True, "ok 3 rows, head seq 3")
    head = client.get("/v2/audit/head", headers=h).json()
    assert head["seq"] == 3 and head["keyed"] is True and head["mac"] == rows[-1]["mac"]


def test_tampering_is_detected(env):
    _client, services, _h = env
    for i in range(4):
        services.audit("cli", "keys:rotate", f"gitgoat/k{i}", "ok")
    rows = services.chain.rows()
    edited = [dict(r) for r in rows]
    edited[1]["result"] = "forbidden"
    assert verify_chain(edited, KEY)[0] is False
    assert verify_chain(rows[:1] + rows[2:], KEY)[0] is False
    assert verify_chain(rows, bytes(32))[0] is False  # wrong key
    assert verify_chain(rows[2:], KEY, rows[2]["prev"], 3)[0] is True  # resume from an anchor


def test_audit_endpoint_is_operator_only(env):
    client, _s, h = env
    assert client.get("/v2/audit", headers=h).status_code == 401
    assert client.get("/v2/audit").status_code == 401
    assert client.get("/v2/audit/head").status_code == 401


def test_offline_cli(env, tmp_path, monkeypatch, capsys):
    _client, services, _h = env
    services.audit("cli", "keys:shred", "gitgoat/tokens", "v1")
    export = tmp_path / "a.jsonl"
    export.write_text("\n".join(json.dumps(r) for r in services.chain.rows()))
    keyfile = tmp_path / "k"
    keyfile.write_text(KEY.hex())
    monkeypatch.setenv("EG_AUDIT_HMAC_KEY_FILE", str(keyfile))
    assert audit_mod.main(["verify", str(export)]) == 0
    monkeypatch.delenv("EG_AUDIT_HMAC_KEY_FILE")
    assert audit_mod.main(["verify", str(export)]) == 1
