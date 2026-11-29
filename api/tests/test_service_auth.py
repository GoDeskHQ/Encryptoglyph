"""EG-02: per-app service credentials and emailed-code operator login (never TOTP)."""

from __future__ import annotations

import email
import re

import pytest
from fastapi.testclient import TestClient

from eg_api import operators as ops_mod
from eg_api.db import Database
from eg_api.http import create_app
from eg_api.kek import LocalKek
from eg_api.services import build

OP = "ops@godesk.io"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("EG_MAIL_OUTBOX_DIR", str(tmp_path / "outbox"))
    monkeypatch.setenv("EG_OPERATOR_EMAILS", OP)
    services = build(Database(f"sqlite:///{tmp_path / 'eg.db'}"), LocalKek(bytes(32)))
    return TestClient(create_app(services)), services, tmp_path / "outbox"


def _last_code(outbox) -> str:
    files = sorted(outbox.glob("*.eml"))
    msg = email.message_from_bytes(files[-1].read_bytes())
    return re.search(r"code: (\d{6})", msg["Subject"]).group(1)


def _sign_in(client, outbox) -> dict:
    assert client.post("/v2/operator/login", json={"email": OP}).status_code == 202
    code = _last_code(outbox)
    out = client.post("/v2/operator/verify", json={"email": OP, "code": code})
    assert out.status_code == 200
    return {"x-eg-operator": out.json()["operator_session"]}


def test_emailed_code_login_issues_session(env):
    client, _s, outbox = env
    headers = _sign_in(client, outbox)
    me = client.get("/v2/whoami", headers=headers).json()
    assert me == {"kind": "operator", "email": OP}
    msg = email.message_from_bytes(max(outbox.glob("*.eml")).read_bytes())
    body = msg.get_payload()[0].get_payload(decode=True).decode()
    assert "authenticator" not in body.lower() and "totp" not in body.lower()


def test_code_is_single_use_and_attempt_limited(env):
    client, _s, outbox = env
    client.post("/v2/operator/login", json={"email": OP})
    code = _last_code(outbox)
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(ops_mod.MAX_ATTEMPTS):
        assert client.post("/v2/operator/verify", json={"email": OP, "code": wrong}).status_code == 401
    # Locked out after max attempts even with the right code.
    assert client.post("/v2/operator/verify", json={"email": OP, "code": code}).status_code == 401


def test_resend_throttled_and_unknown_address_not_enumerable(env):
    client, _s, outbox = env
    client.post("/v2/operator/login", json={"email": OP})
    r1 = client.post("/v2/operator/login", json={"email": OP})
    r2 = client.post("/v2/operator/login", json={"email": "stranger@example.com"})
    assert r1.status_code == r2.status_code == 202
    assert r1.json() == r2.json()
    assert len(list(outbox.glob("*.eml"))) == 1


def test_expired_code_rejected(env, monkeypatch):
    client, services, outbox = env
    client.post("/v2/operator/login", json={"email": OP})
    code = _last_code(outbox)
    services.db.execute("UPDATE eg_login_codes SET expires_unix = 0")
    assert client.post("/v2/operator/verify", json={"email": OP, "code": code}).status_code == 401


def test_operator_issues_scoped_principal_once(env):
    client, services, outbox = env
    headers = _sign_in(client, outbox)
    out = client.post("/v2/admin/principals", headers=headers,
                      json={"name": "gitgoat", "key_prefixes": ["gitgoat/"]})
    assert out.status_code == 201
    token = out.json()["token"]
    assert token.startswith("egs_")
    listed = client.get("/v2/admin/principals", headers=headers).json()["principals"]
    assert "token" not in listed[0] and listed[0]["name"] == "gitgoat"
    me = client.get("/v2/whoami", headers={"authorization": f"Bearer {token}"}).json()
    assert me["kind"] == "service" and me["key_prefixes"] == ["gitgoat/"]
    # Token is stored hashed only.
    row = services.db.one("SELECT token_hash FROM eg_principals")
    assert token not in row[0]
    # Disable revokes immediately.
    pid = out.json()["id"]
    client.post(f"/v2/admin/principals/{pid}/disable", headers=headers)
    assert client.get("/v2/whoami", headers={"authorization": f"Bearer {token}"}).status_code == 401


def test_admin_routes_need_operator(env):
    client, services, _o = env
    token, _p = services.principals.issue("portkyl", ["portkyl/"])
    for headers in ({}, {"authorization": f"Bearer {token}"}, {"x-eg-operator": "nope"}):
        assert client.get("/v2/admin/principals", headers=headers).status_code == 401
        assert client.post("/v2/admin/principals", headers=headers,
                           json={"name": "x", "key_prefixes": ["x/"]}).status_code == 401


def test_principal_scope_checks():
    from eg_api.principals import Principal

    p = Principal("id", "gitgoat", ("gitgoat/",), ("wrap", "unwrap"), "enabled", 0.0, None)
    assert p.can("wrap", "gitgoat/tokens")
    assert not p.can("wrap", "portkyl/seal")
    assert not p.can("keys:rotate", "gitgoat/tokens")
    assert not p.can("wrap", "gitgoatx/tokens")


def test_anonymous_v1_sessions_refused_outside_demo(env, monkeypatch):
    client, _s, outbox = env
    monkeypatch.delenv("EG_DEMO_SESSIONS", raising=False)
    assert client.post("/v1/sessions").status_code == 401
    headers = _sign_in(client, outbox)
    assert client.post("/v1/sessions", headers=headers).status_code == 200


def test_cli_issue_and_health(tmp_path, monkeypatch, capsys):
    import json

    from eg_api import admin

    monkeypatch.setenv("EG_DATABASE_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    monkeypatch.setenv("EG_KEK_PROVIDER", "local")
    monkeypatch.setenv("EG_ALLOW_LOCAL_KEK", "1")
    monkeypatch.setenv("EG_LOCAL_KEK_FILE", str(tmp_path / "kek"))
    assert admin.main(["issue-principal", "portkyl", "--prefix", "portkyl/"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["token"].startswith("egs_")
    assert admin.main(["create-key", "portkyl/seal", "--tenant", "portkyl", "--purpose", "seal"]) == 0
    assert json.loads(capsys.readouterr().out)["current_version"] == 1
    assert admin.main(["health"]) == 0
    assert json.loads(capsys.readouterr().out)["db"] is True
