# ══════════════════════════════════════════════════════════════════
# tf-policy — consumed by Terraform via AppRole "terraform".
#
# Phase 1 scope: read-only, exactly ONE secret.
# Phase 2 EXTENDS this file. Do not read the repo as if Phase 1 were
# untouched: six paths were added on 2026-08-21 and each one is
# justified below. Nothing was removed, and nothing that CHECK 3 in
# verify-phase1.sh denies has been granted.
#
# Vault is deny-by-default: every path absent from this file is denied.
# ══════════════════════════════════════════════════════════════════

# ──────────────────────────────────────────────────────────────────
# PHASE 1 — unchanged
# ──────────────────────────────────────────────────────────────────

# The static secret. In KV v2 the read plane is <mount>/data/<path>.
# Kept even though Phase 2 replaces it with a dynamic credential: it is
# the "before" half of the tfstate demo, and Phase 4 rotates it.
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

# ──────────────────────────────────────────────────────────────────
# PHASE 2 — added
# ──────────────────────────────────────────────────────────────────

# Dynamic PostgreSQL credential. Each read MINTS a new database role with
# a 1h lease; Vault drops the role when the lease ends. This is a `read`
# that has a side effect, which is why `list` is still withheld: listing
# database/creds/ would enumerate every role a compromised token could mint.
path "database/creds/terraform" {
  capabilities = ["read"]
}

# The PUBLIC half of the deploy keypair, and only the public half.
# secret/data/ssh/deploy — the PRIVATE key — is deliberately absent, and
# CHECK 3 of verify-phase1.sh and CHECK 4 of verify-phase2.sh both prove
# that reading it returns 403.
path "secret/data/ssh/deploy-pub" {
  capabilities = ["read"]
}

path "secret/metadata/ssh/deploy-pub" {
  capabilities = ["read"]
}

# Lease lifecycle for the dynamic credential above.
#
# Terraform's ephemeral resources have an open -> renew -> close lifecycle.
# On close the Vault provider revokes the lease, so the database role is gone
# before `terraform apply` returns. Without these grants the apply still
# succeeds and then leaves an orphaned 1h database login behind — a silent
# failure, which is the worst kind.
#
# Both spellings of revoke are granted because the Vault Go API exposes two
# (`Revoke` PUTs sys/leases/revoke with the id in the body; RevokeWithOptions
# PUTs sys/leases/revoke/<id>) and which one a given provider version calls is
# an implementation detail. The capability is identical either way: revoke a
# lease whose ID you already hold.
path "sys/leases/renew" {
  capabilities = ["update"]
}

path "sys/leases/revoke" {
  capabilities = ["update"]
}

path "sys/leases/revoke/*" {
  capabilities = ["update"]
}

# ──────────────────────────────────────────────────────────────────
# DELIBERATELY ABSENT
# ──────────────────────────────────────────────────────────────────
# auth/token/create — the Vault Terraform provider creates a "limited child
#   token" by default and needs this path to do it. Granting it would let this
#   role mint further tokens carrying its own policies. Instead the provider
#   block sets skip_child_token = true and uses the AppRole login token
#   directly, which already expires in 60 minutes. See terraform/main.tf.
#
# secret/data/ssh/deploy — the private key. Ansible's, not Terraform's.
#
# list on anything — enumeration is reconnaissance.
