# Per-app policy (rendered by scripts/openbao-add-app.sh, APP replaced).
# Apps encrypt through Encryptoglyph, not transit. This policy only lets an app read its
# own bootstrap secrets (for example Forgejo SECRET_KEY / INTERNAL_TOKEN) from KV.
path "kv/data/apps/APP/*" {
  capabilities = ["read"]
}
path "kv/metadata/apps/APP/*" {
  capabilities = ["list", "read"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
