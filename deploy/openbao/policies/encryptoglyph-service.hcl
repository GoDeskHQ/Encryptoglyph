# Encryptoglyph eg-api: wrap/unwrap key-version roots with per-app transit KEKs.
# It cannot create, configure, export, rotate or delete KEKs (operators do that with
# scripts/openbao-add-app.sh), cannot read KV, and has no sys access beyond health.
path "transit/keys/eg-kek-*" {
  capabilities = ["read"]
}
path "transit/encrypt/eg-kek-*" {
  capabilities = ["update"]
}
path "transit/decrypt/eg-kek-*" {
  capabilities = ["update"]
}
path "transit/rewrap/eg-kek-*" {
  capabilities = ["update"]
}
path "auth/token/renew-self" {
  capabilities = ["update"]
}
path "auth/token/lookup-self" {
  capabilities = ["read"]
}
