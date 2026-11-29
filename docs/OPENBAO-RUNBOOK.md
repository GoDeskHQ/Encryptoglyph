# OpenBao runbook for Encryptoglyph (EG-04)

OpenBao holds the KEKs (one transit key `eg-kek-<app>` per app). Encryptoglyph stores
only KEK-wrapped key versions in Postgres. OpenBao runs single-node Raft on the internal
compose network for now; the 3-node cluster and snapshots are EG-09.

Open decisions for Dustin (the scripts work either way): who holds the 5 Shamir shares,
and whether to add auto-unseal (transit on a second OpenBao) later. Default: manual
unseal, 3 of 5 shares.

## 1. First boot

```sh
cd deploy
mkdir -p secrets init-out && chmod 700 secrets init-out
cp .env.example .env            # names only; fill in EG_OPERATOR_EMAILS, SMTP host/user, image
openssl rand -base64 32 | tr -d '\n' > secrets/postgres-password
printf 'postgresql://encryptoglyph:%s@postgres:5432/encryptoglyph' "$(cat secrets/postgres-password)" > secrets/database-url
printf '%s' '<smtp password>' > secrets/smtp-password     # from the vault, never chat
chmod 600 secrets/*
docker compose up -d openbao postgres
```

## 2. Initialise (once)

Runs inside the openbao container, so no token or share crosses a process list:

```sh
docker compose exec -T -e OUT=/eg-init -e SECRETS=/eg-secrets -e POL_DIR=/eg-policies \
  openbao sh /eg-scripts/openbao-init.sh --apps gitgoat,portkyl
```

With custodian PGP keys (recommended once custodians are named), copy the 5 public keys
into `init-out/` and add `--pgp-keys /eg-init/a.asc,/eg-init/b.asc,...`; each share is then
encrypted to one custodian and the script stops after init (unseal with step 3).

The script: Shamir 5/3 init, unseal, checks the declarative file audit device,
enables transit, kv-v2 (`kv/`) and AppRole, writes policies `encryptoglyph-service`
(wrap/unwrap only; cannot create, export, rotate or delete KEKs) and `eg-operator`,
creates AppRole `encryptoglyph-service` (1 h tokens) and writes its role/secret ids to
`secrets/` (0600), onboards each app (transit key, `eg-app-<app>` policy and AppRole),
then **revokes the initial root token**. No root token is ever in an env file.

## 3. Unseal after any OpenBao restart

Three custodians each run, and paste their share (hidden input, never stored):

```sh
docker compose exec openbao sh /eg-scripts/openbao-unseal.sh
```

While sealed, eg-api answers 503 for cold keys; apps keep serving from their in-memory
DEK cache (300 s default), so sites stay up through a short reseal.

## 4. After init

1. Give `init-out/share-N` to custodian N (out of band), then `shred -u init-out/share-*`.
2. `sudo chown 65534:65534 secrets/openbao-* secrets/database-url secrets/smtp-password`
   (eg-api runs as `nobody`).
3. `docker compose up -d eg-api eg-console`, then
   `docker compose exec eg-api python -m eg_api.admin health` -> `{"db": true, "kek": {"ok": true}}`.
4. Operators: `docker compose exec eg-api python -m eg_api.admin add-operator you@godesk.io`.
   Operators sign in with an emailed 6-digit code only (never an authenticator app).

## 5. Onboard an app

```sh
# OpenBao side (needs an eg-operator token; see 7)
docker compose exec -T -e BAO_TOKEN openbao sh /eg-scripts/openbao-add-app.sh railyard
# Encryptoglyph side: one scoped service token, shown once; pipe it into the app's secret file
docker compose exec -T eg-api python -m eg_api.admin issue-principal railyard --prefix railyard/ \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"],end="")' > /path/to/app/secrets/eg-token
```

## 6. Rotation

* Key versions (data roots): `POST /v2/keys/<app>/<name>/rotate` (app with `keys:rotate`
  or an operator). Old versions keep opening until `min-version` is raised after a rewrap pass.
* KEKs: transit keys auto-rotate yearly (`auto_rotate_period=8760h`). Wrapped versions
  stay readable; `OpenBaoTransitKek.rewrap` re-encrypts them to the newest KEK version
  without exposing plaintext (EG-07 schedules it).
* Service AppRole secret-id: `bao write -f auth/approle/role/encryptoglyph-service/secret-id`
  into `secrets/openbao-secret-id`, restart eg-api, then destroy the old accessor.

## 7. Break-glass root / operator tokens

There is no standing root token. For admin work, generate one with a share quorum and
revoke it right after:

```sh
docker compose exec openbao bao operator generate-root -init      # prints nonce + OTP
# 3 custodians: bao operator generate-root -nonce=<nonce>   (paste share)
docker compose exec openbao bao operator generate-root -decode=<encoded> -otp=<otp>
# ... do the work (prefer: bao token create -policy=eg-operator -ttl=1h) ...
bao token revoke -self
```

## 8. Test it end to end

`scripts/e2e-service.sh` stands up a fresh non-dev OpenBao, runs `openbao-init.sh`,
starts eg-api with the AppRole provider, issues a principal, and drives
wrap/unwrap/datakey/rotate/rewrap over HTTP with the Python client, across an eg-api
restart and an OpenBao seal/unseal (shares 2, 4, 5). CI runs it as `e2e-service`.

## HA and backups (EG-09)

**Targets.** RPO 24 h (daily backup), RTO 2 h (restore onto a fresh VM from the runbook). Apps cache unwrapped data keys (`EG_KEY_CACHE_TTL`), so a short outage only blocks new keys and cold starts.

**Daily backup (host timer, not an agent).**
1. Create a recovery key pair offline: `age-keygen -o eg-recovery.key`. Keep the secret key OFF the host (Proton Pass via Sam, plus a printed copy with the Shamir custodians). Put only the `age1...` public key on the host.
2. Policy and token for snapshots: `bao policy write eg-backup /eg-policies/eg-backup.hcl`, then `bao token create -policy=eg-backup -period=768h -orphan` into `/etc/encryptoglyph/backup.token` (0600).
3. `/etc/encryptoglyph/backup.env`: `EG_BACKUP_AGE_RECIPIENT=age1...`, `EG_BACKUP_BAO_TOKEN_FILE=/etc/encryptoglyph/backup.token`, `EG_BACKUP_DIR=/opt/encryptoglyph/deploy/backups`, optional `RESTIC_REPOSITORY` / `RESTIC_PASSWORD_FILE` (restic to PBS / D:).
4. Install `deploy/systemd/eg-backup.{service,timer}` and `eg-rotate-due.{service,timer}`, then `systemctl enable --now eg-backup.timer eg-rotate-due.timer`.
5. `/v1/status` shows `backup_health` = ok / stale (>36 h) / failed / missing.

**Monthly restore drill** (scratch VM with the recovery identity, never production): `deploy/systemd/eg-restore-drill.{service,timer}` runs `scripts/eg-restore-drill.sh`, which decrypts the newest backup, restores Postgres into a throwaway container and checks key versions and audit rows, and checks the Raft snapshot. Copy `restore-status.json` back to the production backup dir; `/v1/status` shows `restore_tests`.

**3-node Raft.** See the comment in `deploy/openbao/config.hcl`: one node each on GoDesk3/4/5 (or the Portkyl HA k3s trio), TLS from the Portkyl local CA, `retry_join` on every node, then `bao operator raft list-peers`. Host choice is Dustin's call.
