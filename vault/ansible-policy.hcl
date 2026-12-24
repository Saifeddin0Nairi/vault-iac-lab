# ══════════════════════════════════════════════════════════════════
# ansible-policy — consumed by Ansible via AppRole "ansible".
# Scope: read-only, exactly ONE secret.
# Vault is deny-by-default: every path absent from this file is denied.
# ══════════════════════════════════════════════════════════════════

path "secret/data/ssh/deploy" {
  capabilities = ["read"]
}

path "secret/metadata/ssh/deploy" {
  capabilities = ["read"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "auth/token/revoke-self" {
  capabilities = ["update"]
}
