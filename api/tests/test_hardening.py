"""EG-11: dual-control shred, rate limits, no plaintext or tokens in logs."""

from __future__ import annotations

import base64
import email
import logging
import re

import pytest
from fastapi.testclient import TestClient

from eg_api.db import Database
from eg_api.http import create_app
from eg_api.kek import LocalKek
from eg_api.services import build


def _operator(services, tmp_path, monkeypatch, addr):
    services.operators.add(addr)
    out = tmp_path / addr
    monkeypatch.setenv("EG_MAIL_OUTBOX_DIR", str(out))
    services.operators.request_code(addr)
    msg = email.message_from_bytes(max(out.glob("*.eml")).read_bytes())
    code = re.search(r"code: (\d{6})", msg["Subject"]).group(1)
    return {"x-eg-operator": services.operators.verify(addr, code)[0]}


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("EG_RATE_LIMIT_PER_MIN", "0")
    services = build(Database(f"sqlite:///{tmp_path / 'eg.db'}"), LocalKek(bytes(32)))
    tok, _ = services.principals.issue("gitgoat", ["gitgoat/"])
    services.keys.create("gitgoat/tokens", tenant="gitgoat", purpose="tokens")
    services.keys.rotate("gitgoat/tokens")
    services.keys.set_min_version("gitgoat/tokens", 2)
    a = _operator(services, tmp_path, monkeypatch, "a@godesk.io")
    b = _operator(services, tmp_path, monkeypatch, "b@godesk.io")
    return TestClient(create_app(services)), services, {"authorization": f"Bearer {tok}"}, a, b


def test_shred_needs_two_operators(env):
    client, services, _app, a, b = env
    url = "/v2/keys/gitgoat/tokens/versions/1/shred"
    req = client.post(url, headers=a)
    assert req.status_code == 202
    rid = req.json()["approval_id"]
    assert services.db.one("SELECT state FROM eg_key_versions WHERE version = 1") == ("retired",)
    assert client.post(f"{url}?approve={rid}", headers=a).status_code == 403  # same operator
    done = client.post(f"{url}?approve={rid}", headers=b)
    assert done.status_code == 200, done.text
    assert done.json()["requested_by"] == "a@godesk.io" and done.json()["approved_by"] == "b@godesk.io"
    assert client.post(f"{url}?approve={rid}", headers=b).status_code == 404  # single use


def test_rate_limit_per_caller(env, monkeypatch):
    _client, services, app_h, _a, _b = env
    monkeypatch.setenv("EG_RATE_LIMIT_PER_MIN", "3")
    limited = TestClient(create_app(services))
    codes = [limited.get("/v2/keys", headers=app_h).status_code for _ in range(5)]
    assert codes[:3] == [200, 200, 200] and codes[3:] == [429, 429]
    assert limited.get("/healthz").status_code == 200


def test_no_plaintext_or_token_in_logs(env, caplog):
    client, _s, app_h, _a, _b = env
    caplog.set_level(logging.DEBUG)
    secret = b"plaintext-canary-7781"
    client.post("/v2/wrap", headers=app_h, json={"key_id": "gitgoat/tokens",
                                                 "plaintext_b64": base64.b64encode(secret).decode()})
    client.post("/v2/wrap", headers=app_h, json={"key_id": "portkyl/x", "plaintext_b64": "eA=="})
    text = caplog.text
    assert "plaintext-canary-7781" not in text
    assert base64.b64encode(secret).decode() not in text
    assert app_h["authorization"].split()[1] not in text
