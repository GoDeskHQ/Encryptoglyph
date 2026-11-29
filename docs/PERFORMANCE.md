# Performance (EG-13)

Run `python scripts/bench.py` (local envelope) and, against a deployed eg-api, set `EG_URL`, `EG_TOKEN_FILE` and `EG_BENCH_KEY=<app>/bench` for service latency. Exit code 1 if a budget is missed.

Budgets: local envelope < 50 µs per field; service unwrap < 5 ms p99 on the LAN; 1k ops/s.

Box baseline (2026-11-29, Python 3.13, loopback, local KEK, SQLite, one client, no DEK cache):

| Measure | p50 | p99 |
| --- | --- | --- |
| seal (v3, 19-byte field) | 15.7 µs | 27.0 µs |
| open | 16.0 µs | 27.0 µs |
| service `/v2/unwrap` | 2.27 ms | 4.4 ms |

One synchronous client reached about 410 ops/s; 1k ops/s needs several app workers or uvicorn `--workers 4`. Re-measure on the homelab VM with OpenBao + Postgres before production (the key cache keeps OpenBao off the hot path).

Caching: every SDK caches unwrapped DEKs for `dek_cache_ttl` (300 s) and at most `dek_cache_max_uses` hits (100000), like the AWS Encryption SDK caching CMM. Re-wrap jobs use `POST /v2/rewrap/batch` (100 per call).
