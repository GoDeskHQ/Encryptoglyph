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
