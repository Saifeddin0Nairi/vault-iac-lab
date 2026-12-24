# ══════════════════════════════════════════════════════════════════
# ansible-policy — consumed by Ansible via AppRole "ansible".
#
# Phase 1 scope: read-only, exactly ONE secret.
# Phase 2 adds the public half of the deploy keypair so that both roles
# read the SAME public key from the SAME Vault path — that is what makes
# Phase 4 able to rotate the pair with zero code changes on either side.
# Phase 3 EXTENDS this file again. Do not read the repo as if Phase 1 were
# frozen: two paths were added on 2026-08-22 and both are justified below.
# Nothing was removed. Ansible still holds READ and nothing else — it can
# consume its sudo password but cannot rewrite it.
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
# PHASE 3 - added
# ──────────────────────────────────────────────────────────────────

# The sudo password for the "deploy" account on the target host.
#
# READ ONLY, and the missing capabilities are the point. Ansible cannot
# create or update this path, so a compromised playbook run cannot rewrite
# the password that gates root on every host it reaches - it cannot lock
# the operator out and it cannot install a password it chose itself.
# Writing this secret belongs to scripts/configure-phase3.sh, which runs
# with the operator token. Provisioning and consuming are different
# privileges and they belong to different identities.
#
# tf-policy deliberately does NOT list this path. That denial is the
# Phase 3 must-fail: ansible/playbooks/deny-demo.yml and CHECK 2 of
# scripts/verify-phase3.sh both prove it returns 403.
path "secret/data/ansible/become" {
  capabilities = ["read"]
}

# Version metadata only - created_time, current_version, deletion state.
# Returns no secret value. Phase 4 uses it to detect that a rotation
# happened without first reading the credential.
path "secret/metadata/ansible/become" {
  capabilities = ["read"]
}

# ──────────────────────────────────────────────────────────────────
# DELIBERATELY ABSENT
# ──────────────────────────────────────────────────────────────────
# secret/data/db/creds and database/creds/* — the database is Terraform's
#   problem. Ansible has no business minting database logins.
#
# create/update on secret/data/ansible/become — see the PHASE 3 block above.
#   Read is enough to use a credential. Write is enough to own the host.
#
# sys/wrapping/wrap — Ansible never response-wraps anything. The wrapping in
#   this lab happens in scripts/ansible-approle-env.sh, with the operator
#   token, before Ansible starts.
#
# list on anything — enumeration is reconnaissance.
