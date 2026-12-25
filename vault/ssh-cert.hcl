# ══════════════════════════════════════════════════════════════════
# ansible-cert — bonus: the identity of one Ansible run that logs in with an
# SSH certificate. Applied by scripts/configure-ssh-ca.sh.
#
# It can ask Vault to sign a public key. It reads no secret at all: compare
# with ansible-policy, which has to read the private key itself.
#
# The AppRole sets token_no_default_policy, so these three paths are
# everything this token can do.
# ══════════════════════════════════════════════════════════════════

path "ssh-ca/sign/deploy" {
  capabilities = ["update"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}

# PLAY 3 gives the token back instead of waiting for its end.
path "auth/token/revoke-self" {
  capabilities = ["update"]
}
