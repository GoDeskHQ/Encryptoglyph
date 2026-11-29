# Releasing (EG-05)

GitGoat is the primary forge; GitHub is a mirror and publishes nothing.

1. Bump `VERSION`, `sdk/js/package.json`, `package.json`, `bindings/ts/package.json` and
   `api/pyproject.toml` together; regenerate `api/openapi/encryptoglyph-v2.json`.
2. Merge on GitGoat, then tag `vX.Y.Z` and `bindings/go/vX.Y.Z` on that commit.
3. `release.yml` (GitGoat runners) then:
   * builds `gitgoat.io/godeskadmin/encryptoglyph-api:X.Y.Z` and `:sha-<12>`, runs the
     exposure probe, pushes, signs the digest with cosign (`deploy/cosign.pub`) and verifies;
   * publishes `@godesk/encryptoglyph` to `https://gitgoat.io/api/packages/Godeskadmin/npm/`
     and `eg-crypto` to `https://gitgoat.io/api/packages/Godeskadmin/pypi`.
4. Go: `GOPRIVATE=gitgoat.io go get gitgoat.io/Godeskadmin/Encryptoglyph/bindings/go@vX.Y.Z`
   (netrc with a read token), or vendor it.

Verify an image before deploy:

```sh
cosign verify --insecure-ignore-tlog=true --key deploy/cosign.pub gitgoat.io/godeskadmin/encryptoglyph-api@sha256:<digest>
```

Repo Actions secrets (values in the vault, never in git): `REGISTRY_USER`,
`REGISTRY_TOKEN` (Godeskadmin `write:package`), `COSIGN_PRIVATE_KEY`, `COSIGN_PASSWORD`.
Godeskadmin is a private user, so its packages are private.

The updater (`/v1/update`, `scripts/encryptoglyph-update.py`) reads GitGoat releases;
set `EG_UPDATE_TOKEN_FILE` to a `read:repository` token file because the GitGoat API
requires sign-in.
