# Service API v2 (EG-03)

Internal only. Never route `/v2` through a public edge. The OpenAPI document is committed
at `api/openapi/encryptoglyph-v2.json` and served at `/v2/openapi.json` to authenticated
callers only (FastAPI's public `/docs` and `/openapi.json` stay disabled).

| Method | Path | Op scope | What it does |
| --- | --- | --- | --- |
| POST | `/v2/keys` | `keys:create` | Create named key `app/name` (tenant, purpose, optional rotation_days) |
| GET | `/v2/keys` | `keys:read` | List keys under the caller's prefixes |
| GET | `/v2/keys/{app}/{name}` | `keys:read` | Versions, current, min_version, rotation due/overdue |
| POST | `/v2/keys/{app}/{name}/rotate` | `keys:rotate` | New version becomes current; old versions still open |
| POST | `/v2/keys/{app}/{name}/min-version` | `keys:rotate` | Retire versions below N (after a rewrap pass) |
| POST | `/v2/keys/{app}/{name}/disable` / `enable` | `keys:disable` / operator | Stop/allow all use |
| POST | `/v2/datakey` | `datakey` | Fresh 32-byte DEK plus its wrapped form, for local envelope encryption |
| POST | `/v2/datakey/decrypt` | `datakey` | Unwrap a stored wrapped DEK |
| POST | `/v2/wrap` | `wrap` | Seal a small secret (≤ 64 KiB) |
| POST | `/v2/unwrap` | `unwrap` | Open it; says whether it needs a rewrap |
| POST | `/v2/rewrap` | `rewrap` | Re-seal under the current version without returning plaintext |

Every call takes an optional `context` `{table, record_id, field, schema_version}`. The
key's tenant and purpose are added by the service and bound into the AAD, so a blob only
opens for the same key, row and field. Errors are generic (`decryption failed`).

Clients: Python `eg_crypto.service.ServiceClient`, Node `@godesk/encryptoglyph/service`,
Go `bindings/go/service` (EG-05). All cache unwrapped DEKs for 300 s by default.
