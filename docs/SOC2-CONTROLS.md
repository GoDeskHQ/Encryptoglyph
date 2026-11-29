# SOC 2-aligned controls (EG-11)

Maps the Trust Services Criteria we care about to what Encryptoglyph does and the evidence each control leaves. This is a control map, not an audit report.

| Criterion | Control | Evidence |
| --- | --- | --- |
| CC6.1 logical access | Apps use one scoped service principal each (`egs_` token, hashed at rest, key-prefix + op scopes). Operators sign in with an emailed 6-digit code; never authenticator apps. Operators cannot decrypt app data. | `eg_principals`, `eg_operators`, `/v2/whoami`; tests `test_service_auth.py`, `test_key_api.py::test_operator_manages_but_cannot_decrypt` |
| CC6.1 key custody | KEKs live in OpenBao transit; the service policy can wrap/unwrap only (no export/rotate/delete). Shamir 3-of-5 unseal. | `deploy/openbao/policies/*.hcl`, `docs/OPENBAO-RUNBOOK.md`, init transcript in the change record |
| CC6.2/6.3 provisioning and review | Principals issued/disabled via `eg_api.admin` (audited). Quarterly access review: export `list-principals` and the operator list, sign off in the ticket. | audit rows `principal-issue` / `principal-disable`, review ticket |
| CC6.6 boundary | eg-api on the internal network only; console only through Portkyl edge. Rate limit per caller (`EG_RATE_LIMIT_PER_MIN`). | `deploy/docker-compose.yml`, `scripts/assert-exposure.sh` (CI `built-shell-assert`), `test_hardening.py` |
| CC6.7 data in transit/at rest | XChaCha20-Poly1305 v3 envelopes with key commitment and AAD binding (tenant, purpose, row, field). | `docs/SPEC-ENVELOPE.md`, cross-SDK vectors (Python, Rust, Go, Node, PHP) in CI |
| CC6.8 hardened runtime | `USER nobody`, read-only root fs, all capabilities dropped, `no-new-privileges`. No plaintext or tokens in logs (tested). | `api/Dockerfile`, compose, `test_hardening.py::test_no_plaintext_or_token_in_logs` |
| CC7.2 monitoring | Hash-chained HMAC audit log for every key op; head anchored to WatchTower-Core; `encryptoglyph.alert` lines for shred, disable, KEK rewrap, principal changes. | `eg_audit_chain`, `/v2/audit/head`, `python -m eg_api.audit verify` |
| CC7.1 vulnerability management | gitleaks (full history), pip-audit, npm audit, govulncheck (report), cargo-deny, CycloneDX SBOM in CI. | CI jobs `gitleaks`, `deps-audit`, `rust-core` |
| CC8.1 change management | Every change is a GitGoat PR, merged on GitGoat only, CI on self-hosted runners; images signed with cosign and verified before deploy. | PR history, `docs/RELEASING.md`, `deploy/cosign.pub` |
| CC6.1 destructive ops | Crypto-shred needs two different operators (request + approve within 24 h) and returns a receipt. | `eg_approvals`, shred receipts, audit `shred-request` / `keys:shred` |
| A1.2 availability | Apps cache data keys (TTL); daily age-encrypted backups (OpenBao snapshot + Postgres); RPO 24 h / RTO 2 h. | `backup-status.json`, `/v1/status.backup_health` |
| A1.3 recovery testing | Monthly restore drill on a scratch VM. | `restore-status.json`, `/v1/status.restore_tests` |

Key ceremonies (init, unseal-share handover, KEK rotation, shred) are recorded in the change ticket with who, when, the key fingerprints (never key material) and the audit head `{seq, mac}` before and after.
