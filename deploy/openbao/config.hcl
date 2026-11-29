# OpenBao for Encryptoglyph (EG-04). Single node with integrated (Raft) storage now;
# add retry_join peers for the 3-node GoDesk3/4/5 cluster later (EG-09).
# Internal network only, never published. TLS terminates on the internal listener
# once the Portkyl local CA issues a cert; until then the network is `internal: true`.
ui = false
disable_mlock = false

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

storage "raft" {
  path    = "/openbao/data"
  node_id = "eg-bao-1"
  # EG-09 3-node cluster (GoDesk3/4/5): give each node its own node_id and add, on every node,
  #   retry_join { leader_api_addr = "https://eg-bao-1.home.arpa:8200" }
  #   retry_join { leader_api_addr = "https://eg-bao-2.home.arpa:8200" }
  #   retry_join { leader_api_addr = "https://eg-bao-3.home.arpa:8200" }
  # with TLS from the Portkyl local CA. See docs/OPENBAO-RUNBOOK.md "HA and backups".
}

api_addr     = "http://openbao:8200"
cluster_addr = "http://openbao:8201"

# Declarative audit device (OpenBao 2.x refuses API-enabled audit devices).
audit "file" "file" {
  options {
    file_path = "/openbao/audit/audit.log"
  }
}
