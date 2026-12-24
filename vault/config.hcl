# ══════════════════════════════════════════════════════════════════
# Trusted Secrets Pipeline — single-node, file-backed lab Vault.
# NOT production: TLS is disabled and unsealing is manual Shamir.
# ══════════════════════════════════════════════════════════════════

ui = true

# Vault 2.0.x changed mlock handling in the official images (2.0.1 required
# CAP_IPC_LOCK, 2.0.2 dropped it). With mlock off, Vault's heap — which holds
# DECRYPTED secrets — can be paged to swap.
# Compensating control: disable WSL2 swap. See docs/threat-model.md, row 6.
disable_mlock = true

storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address     = "0.0.0.0:8200"   # container namespace only; host binds loopback
  tls_disable = 1                # LAB ONLY — tokens cross the wire in cleartext
}

api_addr = "http://127.0.0.1:8200"

log_level  = "info"
log_format = "json"   # SIEM-ingestable from day one
