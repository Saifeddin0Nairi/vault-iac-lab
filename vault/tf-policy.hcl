# ══════════════════════════════════════════════════════════════════
# tf-policy — consumed by Terraform via AppRole "terraform".
# Scope: read-only, exactly ONE secret.
# Vault is deny-by-default: every path absent from this file is denied.
# ══════════════════════════════════════════════════════════════════

# The secret itself. In KV v2 the read plane is <mount>/data/<path>.
path "secret/data/db/creds" {
  capabilities = ["read"]
}

# Version metadata ONLY — created_time, current_version, deletion state.
# Returns no secret values. Phase 4 uses this so Terraform can detect that a
# rotation happened without first reading the credential.
path "secret/metadata/db/creds" {
  capabilities = ["read"]
}

# Token self-management. Duplicated from the built-in `default` policy on
# purpose, so this file remains sufficient if `default` is ever detached via
# token_no_default_policy=true.
path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "auth/token/revoke-self" {
  capabilities = ["update"]
}
