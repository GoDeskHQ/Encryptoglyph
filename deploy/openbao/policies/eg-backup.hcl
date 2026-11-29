# EG-09: Raft snapshots only. Token lives in a 0600 file on the backup host.
path "sys/storage/raft/snapshot" {
  capabilities = ["read"]
}
