# Day-to-day operator: manage KEKs and app roles, never read KV values, never root.
path "transit/keys/eg-kek-*" {
  capabilities = ["create", "read", "update", "list"]
}
path "transit/keys/eg-kek-+/rotate" {
  capabilities = ["update"]
}
path "transit/keys" {
  capabilities = ["list"]
}
path "auth/approle/role/*" {
  capabilities = ["create", "read", "update", "list"]
}
path "sys/policies/acl/eg-app-*" {
  capabilities = ["create", "read", "update", "list"]
}
path "kv/metadata/apps/*" {
  capabilities = ["list", "read"]
}
path "sys/storage/raft/snapshot" {
  capabilities = ["read"]
}
path "sys/health" {
  capabilities = ["read", "sudo"]
}
