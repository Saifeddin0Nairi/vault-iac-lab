# ══════════════════════════════════════════════════════════════════
# ssh-cert-operator — bonus: what the operator needs on top of
# operator-policy. Applied by scripts/configure-ssh-ca.sh, which attaches it
# to the operator's identity. operator-policy itself stays as it is.
#
# The operator starts a run and reads the signer's public half. Changing the
# signer, its role or these policies still needs the root token.
# ══════════════════════════════════════════════════════════════════

path "auth/approle/role/ansible-cert/role-id" {
  capabilities = ["read"]
}

path "auth/approle/role/ansible-cert/secret-id" {
  capabilities = ["create", "update"]
}

# Vault answers with the public half only. There is no path for the private one.
path "ssh-ca/config/ca" {
  capabilities = ["read"]
}

path "ssh-ca/roles/deploy" {
  capabilities = ["read"]
}
