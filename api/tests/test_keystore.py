"""EG-01: keys persist across restarts and only wrapped roots hit the database."""

from __future__ import annotations

import base64
import os

import pytest

from eg_api.db import Database
from eg_api.kek import KekError, LocalKek, OpenBaoTransitKek
from eg_api.keystore import KeyDisabled, KeyStore, KeyVersionRetired
from eg_crypto import RecordContext, decrypt, encrypt

CTX = RecordContext("t1", "tokens", "forge_tokens", "row-1", "token_enc")
ROOT = bytes(range(32))


def _store(tmp_path, kek=None, ttl=0.0):
    db = Database(f"sqlite:///{tmp_path / 'eg.db'}")
    return KeyStore(db, kek or LocalKek(ROOT), cache_ttl=ttl)


def test_restart_keeps_keys_and_opens_yesterdays_blob(tmp_path):
    store = _store(tmp_path)
    store.create("gitgoat/tokens", tenant="t1", purpose="tokens")
    _info, ring = store.keyring("gitgoat/tokens")
    blob = encrypt(ring, CTX, b"forge-token")
    store.db.close()

    restarted = _store(tmp_path)  # new process: new connection, empty cache
    version = restarted.version_of("gitgoat/tokens", blob)
    _info, ring2 = restarted.keyring("gitgoat/tokens", for_versions=(version,))
    assert decrypt(ring2, CTX, blob) == b"forge-token"


def test_database_never_holds_plaintext_roots(tmp_path):
    store = _store(tmp_path, ttl=300)
    store.create("portkyl/seal", tenant="portkyl", purpose="seal")
    root = store._root(store.get("portkyl/seal"), 1)
    raw = (tmp_path / "eg.db").read_bytes()
    assert root not in raw
    assert base64.b64encode(root) not in raw
    assert root.hex().encode() not in raw


def test_rotation_keeps_old_versions_until_min_version(tmp_path):
    store = _store(tmp_path)
    store.create("app/k", tenant="t1", purpose="tokens", rotation_days=90)
    _i, ring1 = store.keyring("app/k")
    old = encrypt(ring1, CTX, b"v1 data")
    info = store.rotate("app/k")
    assert info.current_version == 2
    _i, ring2 = store.keyring("app/k", for_versions=(1,))
    assert decrypt(ring2, CTX, old) == b"v1 data"
    assert ring2.current == "app.k.v2"
    store.set_min_version("app/k", 2)
    with pytest.raises(KeyVersionRetired):
        store.keyring("app/k", for_versions=(1,))
    pub = store.get("app/k").public()
    assert [v["state"] for v in pub["versions"]] == ["retired", "active"]
    assert pub["rotation_overdue"] is False


def test_disabled_key_refuses_use(tmp_path):
    store = _store(tmp_path)
    store.create("app/k", tenant="t1", purpose="tokens")
    store.set_state("app/k", "disabled")
    with pytest.raises(KeyDisabled):
        store.keyring("app/k")


def test_duplicate_and_bad_ids_rejected(tmp_path):
    store = _store(tmp_path)
    store.create("app/k", tenant="t1", purpose="tokens")
    with pytest.raises(FileExistsError):
        store.create("app/k", tenant="t1", purpose="tokens")
    for bad in ("App/k", "nokey", "a/b/c", "../x"):
        with pytest.raises(ValueError):
            store.create(bad, tenant="t1", purpose="tokens")


def test_wrong_kek_cannot_unwrap(tmp_path):
    store = _store(tmp_path)
    store.create("app/k", tenant="t1", purpose="tokens")
    other = _store(tmp_path, kek=LocalKek(bytes(32)))
    with pytest.raises(KekError):
        other.keyring("app/k")


def test_local_kek_refused_without_opt_in(monkeypatch, tmp_path):
    monkeypatch.delenv("EG_ALLOW_LOCAL_KEK", raising=False)
    monkeypatch.setenv("EG_LOCAL_KEK_FILE", str(tmp_path / "kek"))
    with pytest.raises(KekError):
        LocalKek.from_env()
    monkeypatch.setenv("EG_ALLOW_LOCAL_KEK", "1")
    assert LocalKek.from_env().name == "local"
    assert oct((tmp_path / "kek").stat().st_mode & 0o777) == "0o600"


@pytest.mark.skipif(not os.environ.get("EG_TEST_OPENBAO_ADDR"), reason="no local OpenBao")
def test_openbao_transit_roundtrip_and_restart(tmp_path):
    kek = OpenBaoTransitKek(
        os.environ["EG_TEST_OPENBAO_ADDR"], token=os.environ["EG_TEST_OPENBAO_TOKEN"]
    )
    store = _store(tmp_path, kek=kek)
    store.create("ci/openbao", tenant="t1", purpose="tokens")
    _i, ring = store.keyring("ci/openbao")
    blob = encrypt(ring, CTX, b"via transit")
    row = store.db.one("SELECT wrapped FROM eg_key_versions WHERE key_id = 'ci/openbao'")
    assert row[0].startswith("bao:transit:vault:v")
    fresh = _store(tmp_path, kek=OpenBaoTransitKek(
        os.environ["EG_TEST_OPENBAO_ADDR"], token=os.environ["EG_TEST_OPENBAO_TOKEN"]))
    _i, ring2 = fresh.keyring("ci/openbao")
    assert decrypt(ring2, CTX, blob) == b"via transit"
    # AAD binds the wrapped root to its key id/version: a copied row will not open.
    with pytest.raises(KekError):
        kek.unwrap("eg-kek-ci", row[0], b"encryptoglyph/key-version/v1|ci/other|1")


@pytest.mark.skipif(not os.environ.get("EG_TEST_POSTGRES_URL"), reason="no local Postgres")
def test_postgres_backend_persists():
    url = os.environ["EG_TEST_POSTGRES_URL"]
    db = Database(url)
    db.execute("DELETE FROM eg_key_versions WHERE key_id LIKE 'pgtest/%'")
    db.execute("DELETE FROM eg_keys WHERE key_id LIKE 'pgtest/%'")
    store = KeyStore(db, LocalKek(ROOT), cache_ttl=0)
    store.create("pgtest/k", tenant="t1", purpose="tokens")
    store.rotate("pgtest/k")
    _i, ring = store.keyring("pgtest/k")
    blob = encrypt(ring, CTX, b"pg")
    db.close()
    again = KeyStore(Database(url), LocalKek(ROOT), cache_ttl=0)
    _i, ring2 = again.keyring("pgtest/k")
    assert decrypt(ring2, CTX, blob) == b"pg"
    assert again.get("pgtest/k").current_version == 2
