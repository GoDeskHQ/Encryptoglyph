# Persistent key store and KEK providers (EG-01)

Encryptoglyph keeps **named keys** (`<app>/<name>`, for example `gitgoat/tokens` or
`portkyl/seal`). Each key has numbered versions. A version is a random 32-byte
Encryptoglyph root key that exists in plaintext only in process memory. The database
stores `KEK.wrap(root, aad = "encryptoglyph/key-version/v1|<key_id>|<version>")`, so a
wrapped row copied onto another key or version will not unwrap.

| Piece | Where |
| --- | --- |
| Key metadata, versions (wrapped), audit, app principals | Postgres (`EG_DATABASE_URL` or `EG_DATABASE_URL_FILE`); SQLite for tests/dev |
| KEK | OpenBao transit, one `eg-kek-<app>` key per app (`EG_KEK_PROVIDER=openbao`) |
| Dev/test KEK | `EG_KEK_PROVIDER=local` + `EG_ALLOW_LOCAL_KEK=1` + `EG_LOCAL_KEK_FILE` (refused otherwise) |
| Unwrapped roots | in-memory cache, `EG_KEY_CACHE_TTL` seconds (default 300) |

Envelope headers carry the version kid (`gitgoat.tokens.v3`), so every active version
opens its own blobs. `rotate` adds a version; `min_version` retires older ones once a
re-wrap pass is done (EG-07 automates that pass).

OpenBao login: `EG_OPENBAO_ADDR`, then either AppRole (`EG_OPENBAO_ROLE_ID_FILE`,
`EG_OPENBAO_SECRET_ID_FILE`) or `EG_OPENBAO_TOKEN_FILE`. Secrets are read from files,
never from env values. See `docs/OPENBAO-RUNBOOK.md` (EG-04) for init, unseal and policy.

Availability: apps cache unwrapped data keys in memory with a bounded TTL, and the
service caches roots, so a short OpenBao or Encryptoglyph outage does not take sites
down. Only new keys and cold starts need both up.

## Service auth (EG-02)

* **Apps** call `/v2` with `Authorization: Bearer egs_<id>_<secret>`. An operator issues
  one principal per app, scoped to key prefixes (`gitgoat/`) and ops. Only a hash of the
  token is stored; there is no 30-day cap for service principals; `disable` revokes.
* **Operators** sign in with an **emailed 6-digit code only** (never authenticator
  apps or TOTP): `POST /v2/operator/login {email}` then `POST /v2/operator/verify
  {email, code}` returns an `X-EG-Operator` session (8 h). Codes: 10-minute expiry,
  5 attempts, one send per 60 s, no address enumeration. Allow-list with
  `EG_OPERATOR_EMAILS` or `python -m eg_api.admin add-operator`.
* Mail: `EG_SMTP_HOST`, `EG_SMTP_PORT`, `EG_SMTP_USER`, `EG_SMTP_PASSWORD_FILE`,
  `EG_MAIL_FROM` (tests use `EG_MAIL_OUTBOX_DIR`).
* `POST /v1/sessions` (the in-memory console keyring) now needs an operator session,
  unless `EG_DEMO_SESSIONS=1` (tests and local demos only).
* Bootstrap without mail: `docker compose exec eg-api python -m eg_api.admin
  issue-principal portkyl --prefix portkyl/` prints the token once.

## Rotation, re-wrap and crypto-shred (EG-07)

- **Schedule.** `rotation_days` per key (set `EG_DEFAULT_ROTATION_DAYS` for new keys; the audit plan is 90 for data keys, 365 for KEK-style keys). `GET /v2/keys` reports `rotation_overdue`.
- **Rotate on a server timer.** `python -m eg_api.admin rotate-due` rotates every overdue enabled key (daily systemd timer on the host, not an agent).
- **App re-wrap pass.** Apps walk their own tables and call `POST /v2/rewrap/batch` (up to 100 blobs, each with its record context). No plaintext comes back; items fail independently.
- **Retire.** After a full pass, `POST /v2/keys/{app}/{name}/min-version`. Older versions are refused with 409.
- **Crypto-shred.** Operator-only `POST /v2/keys/{app}/{name}/versions/{n}/shred` (or `admin shred-version`) destroys a retired version's wrapped root and returns a receipt (`kid`, `fingerprint`, `shredded_unix`, `receipt_sha256`). Keep receipts with the change record. The current version and versions at or above `min_version` cannot be shredded.
- **KEK rotation.** Rotate the OpenBao transit key, then `admin rewrap-kek`. Only the stored version roots are re-wrapped (OpenBao `rewrap`, no plaintext leaves OpenBao); app blobs are untouched.

## Audit log (EG-08)

Every key operation appends to `eg_audit_chain` (seq, time, actor, op, key id, result, request id; never plaintext). Each row's HMAC-SHA256 (key file `EG_AUDIT_HMAC_KEY_FILE`, compose secret `audit-hmac-key`) covers the previous row's MAC.

- `GET /v2/audit?after=<seq>&limit=<n>`: operators only. `GET /v2/audit/head`: any authenticated caller; anchor `{seq, mac}` periodically into WatchTower-Core (and alert if `keyed` is false).
- Offline: `python -m eg_api.admin audit-export > audit.jsonl`, then `python -m eg_api.audit verify audit.jsonl` with the same key file. Exit 1 on any edit, gap, reorder or wrong key.
- Shred, disable, KEK rewrap and principal issue/disable also log an `encryptoglyph.alert` WARNING line for Loki.
