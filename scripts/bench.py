#!/usr/bin/env python3
"""EG-13 benchmark. Local envelope seal/open per field, and (optional) service p50/p99.

    python scripts/bench.py                      # local envelope only
    EG_URL=http://eg-api:8000 EG_TOKEN_FILE=... EG_BENCH_KEY=app/bench python scripts/bench.py

Budgets (audit EG-13): local envelope < 50 us per field; service unwrap < 5 ms p99 on the LAN.
"""

from __future__ import annotations

import os
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "api"))

from eg_crypto import Keyring, RecordContext, decrypt, encrypt


def pct(samples: list[float], p: float) -> float:
    s = sorted(samples)
    return s[min(len(s) - 1, int(len(s) * p))]


def local(n: int = 20000) -> dict:
    ring = Keyring({"k1": os.urandom(32)}, "k1")
    ctx = RecordContext("tenant", "purpose", "users", "42", "email")
    value = b"someone@example.com"
    seal, opened = [], []
    for _ in range(n):
        t = time.perf_counter()
        blob = encrypt(ring, ctx, value)
        seal.append(time.perf_counter() - t)
        t = time.perf_counter()
        decrypt(ring, ctx, blob)
        opened.append(time.perf_counter() - t)
    us = lambda xs: round(statistics.median(xs) * 1e6, 1)
    return {"seal_us_p50": us(seal), "open_us_p50": us(opened),
            "seal_us_p99": round(pct(seal, 0.99) * 1e6, 1), "open_us_p99": round(pct(opened, 0.99) * 1e6, 1)}


def service(n: int = 2000) -> dict | None:
    url, token_file, key = os.environ.get("EG_URL"), os.environ.get("EG_TOKEN_FILE"), os.environ.get("EG_BENCH_KEY")
    if not (url and token_file and key):
        return None
    from eg_crypto.service import ServiceClient

    eg = ServiceClient(url, token_file=token_file, dek_cache_ttl=0)
    tenant, purpose = key.split("/", 1)
    eg.ensure_key(key, tenant, purpose)
    ct = eg.wrap(key, b"bench")
    lat = []
    start = time.perf_counter()
    for _ in range(n):
        t = time.perf_counter()
        eg.unwrap(key, ct)
        lat.append(time.perf_counter() - t)
    took = time.perf_counter() - start
    return {"unwrap_ms_p50": round(statistics.median(lat) * 1e3, 2), "unwrap_ms_p99": round(pct(lat, 0.99) * 1e3, 2),
            "ops_per_s_single_client": round(n / took)}


if __name__ == "__main__":
    out = {"local": local()}
    svc = service()
    if svc:
        out["service"] = svc
    print(out)
    ok = out["local"]["seal_us_p50"] < 50 and out["local"]["open_us_p50"] < 50
    if svc:
        ok = ok and svc["unwrap_ms_p99"] < 5
    sys.exit(0 if ok else 1)
