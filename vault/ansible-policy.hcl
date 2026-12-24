# ══════════════════════════════════════════════════════════════════
# ansible-policy — consumed by Ansible via AppRole "ansible".
#
# Phase 1 scope: read-only, exactly ONE secret.
# Phase 2 adds the public half of the deploy keypair so that both roles
# read the SAME public key from the SAME Vault path — that is what makes
# Phase 4 able to rotate the pair with zero code changes on either side.
#
# Vault is deny-by-default: every path absent from this file is denied.
# ══════════════════════════════════════════════════════════════════

# ──────────────────────────────────────────────────────────────────
# PHASE 1 — unchanged
# ──────────────────────────────────────────────────────────────────

# The PRIVATE key. Ansible's alone — tf-policy does not list this path.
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

# ──────────────────────────────────────────────────────────────────
# PHASE 2 — added
# ──────────────────────────────────────────────────────────────────

# The PUBLIC half, shared with tf-policy. A public key is not confidential;
# it is in Vault so that the keypair has exactly one source of truth.
# Ansible reads it to assert that the private key it holds matches the key
# Terraform actually installed on the target.
path "secret/data/ssh/deploy-pub" {
  capabilities = ["read"]
}

path "secret/metadata/ssh/deploy-pub" {
  capabilities = ["read"]
}

# ──────────────────────────────────────────────────────────────────
# DELIBERATELY ABSENT
# ──────────────────────────────────────────────────────────────────
# secret/data/db/creds and database/creds/* — the database is Terraform's
#   problem. Ansible has no business minting database logins.
