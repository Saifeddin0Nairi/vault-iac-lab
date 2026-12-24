# ==================================================================
# operator-policy - the HUMAN identity that provisions this lab.
#
# Phase 4.3. Replaces the bootstrap root token as the identity every
# configure*.sh and scripts/rotate-and-verify.sh runs as.
#
# HOW THIS LIST WAS BUILT. Not from memory and not from the Vault
# documentation's example policies: from the scripts. Every `vault`
# invocation in scripts/*.sh and scripts/lib/common.sh was enumerated
# with
#
#     grep -nE '\bvault (kv|read|write|list|policy|token|lease|audit|operator|secrets|auth)' \
#       scripts/*.sh scripts/lib/*.sh
#
# and each surviving path appears below, one at a time, with the script
# and line that needs it. There is no wildcard on secret/ and none on
# sys/policies/acl/ - a wildcard there is a policy that can rewrite
# itself, which is not a policy.
#
# Vault is deny-by-default: every path absent from this file is denied.
# The `default` policy is ALSO attached to this token, and that is what
# makes `vault kv` work at all - the KV CLI resolves the mount version
# through sys/internal/ui/mounts/* before every call. Read the two
# together; `vault token capabilities` shows the union.
#
# LOGIN ENDPOINTS ARE NOT LISTED, deliberately. auth/approle/login and
# auth/userpass/login/* are unauthenticated in Vault - the token you are
# holding is irrelevant to them - so granting them would be noise that
# looks like a grant.
# ==================================================================

# ------------------------------------------------------------------
# 1. SEEING WHAT IS MOUNTED
# ------------------------------------------------------------------
# scripts/configure.sh :: step_kv                 `vault secrets list`
# scripts/configure-phase3.sh :: step_preflight   `vault secrets list`
# scripts/lib/common.sh :: vault_db_mounted       `vault secrets list`
#
# read, NOT sudo. Listing mounts is not mount MANAGEMENT: this token
# cannot enable, move or unmount anything. sys/mounts/<path> is absent
# below, so `vault secrets enable` returns 403 - mounting is a one-time
# root action and step_kv detects the existing mount instead.
path "sys/mounts" {
  capabilities = ["read"]
}

# scripts/configure.sh :: step_approle            `vault auth list`
# Same shape, same reason. sys/auth/<path> is absent, so this token
# cannot enable or disable an auth method.
path "sys/auth" {
  capabilities = ["read"]
}

# ------------------------------------------------------------------
# 2. THE STATIC KV SECRETS - one path at a time
# ------------------------------------------------------------------
# In KV v2 the write plane is <mount>/data/<path> and the version
# history is <mount>/metadata/<path>. Both are named explicitly for
# each secret. `secret/*` would have been one line and would also have
# granted every secret this Vault will ever hold.

# scripts/configure.sh :: write_db_creds          `vault kv put`
# scripts/verify-all.sh section C                 `vault kv get`
path "secret/data/db/creds" {
  capabilities = ["create", "update", "read"]
}

path "secret/metadata/db/creds" {
  capabilities = ["read"]
}

# scripts/configure.sh :: write_ssh_deploy        `vault kv put`
# scripts/configure.sh :: stored_ssh_fingerprint  `vault kv get`
# scripts/configure-phase2.sh :: step_deploy_pub  `vault kv get`
path "secret/data/ssh/deploy" {
  capabilities = ["create", "update", "read"]
}

path "secret/metadata/ssh/deploy" {
  capabilities = ["read"]
}

# scripts/configure-phase2.sh :: step_deploy_pub  `vault kv put`
# scripts/verify-all.sh section C                 fingerprint comparison
path "secret/data/ssh/deploy-pub" {
  capabilities = ["create", "update", "read"]
}

path "secret/metadata/ssh/deploy-pub" {
  capabilities = ["read"]
}

# scripts/configure-phase3.sh :: write_become_secret   `vault write secret/data/...`
# scripts/rotate-and-verify.sh :: snapshot_before      `vault kv get -field=password_hash`
#
# The operator WRITES this path and ansible-policy only READS it. That
# asymmetry is the Phase 4 must-fail (verify-phase4.sh CHECK 3) and it
# is the whole reason a provisioning identity exists separately from a
# consuming one.
path "secret/data/ansible/become" {
  capabilities = ["create", "update", "read"]
}

path "secret/metadata/ansible/become" {
  capabilities = ["read"]
}

# ------------------------------------------------------------------
# 3. CLOSING THE ROTATION WINDOW
# ------------------------------------------------------------------
# scripts/rotate-and-verify.sh :: main_close_window
#     `vault kv destroy -versions=N-1 secret/ansible/become`
#
# IRREVERSIBLE. `vault kv undelete` cannot bring back a destroyed
# version; only the soft delete below is reversible. The script refuses
# without --yes and measures every consumer first, and this grant is
# what lets that measured decision be carried out.
path "secret/destroy/ansible/become" {
  capabilities = ["update"]
}

# The reversible alternative the same script recommends when a consumer
# cannot be inspected: soft-delete N-1, wait one change window, then
# destroy. That advice is unusable if the path is denied.
path "secret/delete/ansible/become" {
  capabilities = ["update"]
}

path "secret/undelete/ansible/become" {
  capabilities = ["update"]
}

# ------------------------------------------------------------------
# 4. THE APPROLES
# ------------------------------------------------------------------
# scripts/configure.sh :: configure_role       `vault write auth/approle/role/<r>`
# scripts/verify-all.sh section C              `vault read auth/approle/role/<r>`
path "auth/approle/role/terraform" {
  capabilities = ["create", "update", "read"]
}

path "auth/approle/role/ansible" {
  capabilities = ["create", "update", "read"]
}

# scripts/configure.sh :: configure_role       `vault read .../role-id`
# scripts/verify-phase1.sh :: login_as         and every other verify script
path "auth/approle/role/terraform/role-id" {
  capabilities = ["read"]
}

path "auth/approle/role/ansible/role-id" {
  capabilities = ["read"]
}

# scripts/tf-approle-env.sh, scripts/ansible-approle-env.sh
#     `vault write -f -wrap-ttl=120s .../secret-id`
# scripts/verify-phase{1,2,3,4}.sh :: login_as
#
# This is the credential-minting grant, and it is the one worth staring
# at: anything holding it can mint a SecretID for either machine role
# and therefore act as that role. It is not avoidable - minting is what
# the helper scripts do - and it is why every mint is query 4 of
# scripts/incident-response.sh. A BURST of mints is the signal.
path "auth/approle/role/terraform/secret-id" {
  capabilities = ["create", "update"]
}

path "auth/approle/role/ansible/secret-id" {
  capabilities = ["create", "update"]
}

# ------------------------------------------------------------------
# 5. THE DATABASE SECRETS ENGINE
# ------------------------------------------------------------------
# scripts/configure-phase2.sh :: step_db_engine    `vault write database/config/...`
# scripts/lib/common.sh :: vault_db_connection_exists
path "database/config/pg-appdb" {
  capabilities = ["create", "update", "read"]
}

# scripts/configure-phase2.sh :: step_db_role      `vault write database/roles/...`
# scripts/verify-all.sh section C                  default_ttl assertion
path "database/roles/terraform" {
  capabilities = ["create", "update", "read"]
}

# scripts/configure-phase2.sh :: step_db_engine
#     `vault write -force database/rotate-root/pg-appdb`
#
# KEPT REACHABLE, deliberately, and it is not free. It fires only on
# --reconfigure-db, and after it fires nothing outside Vault knows
# vault_root's password - destroy Vault's storage without destroying
# the postgres volume and that role is unmanageable. The alternative
# was to leave the path denied and have --reconfigure-db die halfway
# through, with a bootstrap password already live in PostgreSQL. A
# half-run rotation is worse than a documented one.
path "database/rotate-root/pg-appdb" {
  capabilities = ["update"]
}

# database/creds/terraform is DELIBERATELY ABSENT - see the end of this
# file. The operator provisions the role; Terraform consumes it.

# ------------------------------------------------------------------
# 6. LEASES
# ------------------------------------------------------------------
# Makefile :: tf-leases        `vault list sys/leases/lookup/database/creds/terraform`
# Named to the exact prefix. `sys/leases/lookup/*` would enumerate every
# lease in the cluster, which is reconnaissance.
path "sys/leases/lookup/database/creds/terraform" {
  capabilities = ["list"]
}

# scripts/verify-phase2.sh :: `vault lease lookup <id>` - a PUT with the
# lease id in the body, not in the path.
path "sys/leases/lookup" {
  capabilities = ["update"]
}

# scripts/verify-phase2.sh :: cleanup    `vault lease revoke <id>`
path "sys/leases/revoke" {
  capabilities = ["update"]
}

# Makefile :: tf-clean-leases  `vault lease revoke -prefix database/creds/terraform`
# Prefix revocation is a bulk operation, so it is bound to the ONE
# prefix this lab creates leases under. sys/leases/revoke-prefix/*
# would revoke every lease in the cluster in one call.
path "sys/leases/revoke-prefix/database/creds/terraform" {
  capabilities = ["update"]
}

# ------------------------------------------------------------------
# 7. POLICY MANAGEMENT - named, never wildcarded
# ------------------------------------------------------------------
# scripts/configure.sh :: step_policies
# scripts/configure-phase2.sh :: step_policies
# scripts/configure-phase3.sh :: step_policies
#     `vault policy write tf-policy vault/tf-policy.hcl`
#     `vault policy read  tf-policy`
#
# NAMED ESCALATION, and it is the one this identity genuinely still
# has. Anything that can rewrite tf-policy can grant tf-policy `sudo`
# on `*`, then mint a terraform SecretID with the grant in section 4
# and log in as a role that is now root-equivalent. Two hops, no
# passwords, entirely inside the audit log.
#
# It is NOT removable: re-applying both policy files is what all three
# configure scripts do, and the brief for this identity is that it can
# run all three.
#
# COMPENSATING CONTROLS, and where the detection lives:
#   a. This token cannot write its OWN policy - see the read-only grant
#      below - so it cannot widen itself in place. The escalation has
#      to go through a second identity, which puts an approle login in
#      the audit log next to the policy write.
#   b. Every write to sys/policies/acl/ is query 5 of
#      scripts/incident-response.sh.
#   c. scripts/verify-phase4.sh CHECK 7 asserts, against the LIVE
#      policies rather than the files, that neither machine policy has
#      grown `sudo`, a wildcard, or the paths its own must-fail
#      depends on. A widened live policy fails the gate.
path "sys/policies/acl/tf-policy" {
  capabilities = ["create", "update", "read"]
}

path "sys/policies/acl/ansible-policy" {
  capabilities = ["create", "update", "read"]
}

# READ ONLY, and the missing capabilities are the point. This identity
# can see its own scope and cannot change it. Widening operator-policy
# is a recovery-ceremony action - docs/phase4-rotation.md section 8.6.
path "sys/policies/acl/operator-policy" {
  capabilities = ["read"]
}

# ------------------------------------------------------------------
# 8. RESPONSE WRAPPING
# ------------------------------------------------------------------
# scripts/tf-approle-env.sh, scripts/ansible-approle-env.sh
#     `vault write -f -wrap-ttl=120s ...`
#
# The -wrap-ttl header asks Vault to wrap the response, and the token
# making the request needs this path to be allowed to ask.
# sys/wrapping/unwrap is NOT here and is not needed: the wrapping token
# carries its own single-use response-wrapping policy, which is exactly
# the property that makes a used-up wrapper a DETECTED interception.
path "sys/wrapping/wrap" {
  capabilities = ["update"]
}

# ------------------------------------------------------------------
# 9. TOKEN SELF-MANAGEMENT
# ------------------------------------------------------------------
# Duplicated from the built-in `default` policy on purpose, so this file
# remains sufficient if `default` is ever detached with
# token_no_default_policy=true. Same reasoning as tf-policy.hcl.
path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "auth/token/revoke-self" {
  capabilities = ["update"]
}

# scripts/verify-phase4.sh CHECK 7 asks the policy engine what it can do
# before it tries anything. Also in `default`; named here for the same
# reason as the three above.
path "sys/capabilities-self" {
  capabilities = ["update"]
}

# ------------------------------------------------------------------
# 10. CHANGING THE OPERATOR PASSWORD
# ------------------------------------------------------------------
# The password-only sub-path, NOT auth/userpass/users/operator itself.
# The parent path carries token_policies, so `update` on it would let
# this identity rewrite its own policy list - the escalation section 7
# just refused. The sub-path can only set a password.
path "auth/userpass/users/operator/password" {
  capabilities = ["update"]
}

# ==================================================================
# DELIBERATELY ABSENT - each one is a decision, not an oversight
# ==================================================================
#
# sys/audit and sys/audit/*  - SUDO-PROTECTED. Granting sudo here to
#   let scripts/configure.sh step 1 run `vault audit list` would also
#   grant `delete sys/audit/file`, which turns the audit device off.
#   An identity that can silently stop the only evidence trail is not
#   meaningfully less powerful than root for anything section 9 of the
#   write-up claims to be able to investigate. The device is enabled
#   ONCE, by root, at bootstrap; configure.sh now probes it
#   BEHAVIOURALLY - it makes a request and checks that a NEW entry
#   appeared - which proves the device is WRITING, not merely listed.
#   See scripts/lib/common.sh :: audit_device_live.
#
# sys/audit-hash/file  - the HMAC oracle. `vault write sys/audit-hash/file
#   input=<candidate>` returns the same HMAC the audit log stores, so
#   anything holding it can confirm a guessed value against the log.
#   That is fine for a 32-character password and fatal for a low-entropy
#   field: a KV version number has about ten candidates, so the HMAC of
#   `.request.data.version` is recoverable by enumeration. Denying it
#   keeps the audit log a proof of ACCESS instead of a confirmation
#   oracle for CONTENT. scripts/incident-response.sh :: hash-candidate
#   is the one subcommand that needs it, it detects the 403 and says so,
#   and the way to run it is the recovery ceremony - which needs 3 of 5
#   shares, the same quorum that could already read every secret.
#
# auth/token/create  - this identity cannot mint tokens. Not for itself,
#   not carrying its own policies, not carrying root. Every token in
#   this lab comes from an approle or userpass login, which means every
#   one of them has a login line in the audit log.
#
# sys/seal, sys/step-down, sys/remount, sys/rotate  - break-glass
#   cluster operations. `make seal` therefore no longer works as the
#   operator; the equivalent without a root token is
#   `cd vault && docker compose --profile prod stop vault`, which brings
#   Vault back sealed for the same reason.
#
# secret/destroy/ssh/deploy  - the keypair's own rotation window. Phase
#   4.2 left version N-1 of the private key readable on purpose
#   (threat-model row 36): closing that window needs a measurement -
#   "no host anywhere still trusts the old public key" - that this lab
#   has no way to take. An ungranted destroy is honest about that; a
#   granted one would invite closing a window nobody measured.
#
# database/creds/terraform  - minting a database login is Terraform's
#   job. The operator writes the role that defines it and never reads
#   the credential, so a compromised operator session leaves no
#   PostgreSQL login behind.
#
# auth/userpass/users/operator  - see section 10. Password yes, policy
#   list no.
#
# list on secret/  - enumeration is reconnaissance. Same rule as
#   tf-policy.hcl and ansible-policy.hcl.
#
# any wildcard at all - there is not one in this file. `vault token
#   capabilities <token> secret/data/anything-else` returns `deny`, and
#   verify-phase4.sh CHECK 7 asserts exactly that.
