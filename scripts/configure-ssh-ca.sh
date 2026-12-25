#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/configure-ssh-ca.sh — bonus: Vault signs SSH keys.
#
#   ./scripts/configure-ssh-ca.sh        needs the root token, once
#
# Week 4 rotates the SSH key: a new pair in Vault, a new server that knows it,
# and an old key that stays readable for a while. Here no user key is stored
# anywhere. Every run makes its own pair, Vault signs the public half for five
# minutes, and the server trusts that signature.
#
# What this creates:
#   ssh-ca/                  an SSH secrets engine. The signing key is made
#                            inside Vault, and no request can read it back.
#   ssh-ca/roles/deploy      what it signs: the user deploy, five minutes, no
#                            terminal, no forwarding
#   auth/approle/role/ansible-cert
#                            the identity of one run. It can ask for a
#                            signature and reads no secret.
#
# The weeks 1 to 4 are not touched: other paths, other policies, another server.
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/ssh-cert.sh
source "$SCRIPT_DIR/lib/ssh-cert.sh"

step_engine() {
  if vault secrets list -format=json | jq -e --arg p "$SSH_CA/" 'has($p)' >/dev/null; then
    skip "SSH secrets engine already enabled at $SSH_CA/"
  else
    # The serial number and the user name are not secrets. In clear text, the
    # audit log can be matched with the log of the server.
    vault secrets enable -path="$SSH_CA" -description="Signs SSH keys for one run" \
        -audit-non-hmac-response-keys=serial_number \
        -audit-non-hmac-request-keys=valid_principals ssh >/dev/null
    ok "SSH secrets engine enabled at $SSH_CA/"
  fi

  if vault read "$SSH_CA/config/ca" >/dev/null 2>&1; then
    skip "the signing key exists already"
  else
    vault write "$SSH_CA/config/ca" generate_signing_key=true key_type=ed25519 >/dev/null
    ok "signing key made inside Vault. Its private half never leaves"
  fi
  log "    public half: $(vault read -field=public_key "$SSH_CA/config/ca" | ssh-keygen -lf - | cut -d' ' -f2)"
}

step_role() {
  jq -n --arg user "$CERT_USER" '{
    key_type:                 "ca",
    allow_user_certificates:  true,
    allowed_users:            $user,
    default_user:             $user,
    allowed_user_key_lengths: {ec: 256},
    default_extensions:       {},
    ttl:                      "5m",
    max_ttl:                  "5m"
  }' | vault write "$SSH_CA/roles/$CERT_USER" - >/dev/null
  ok "role '$CERT_USER': user $CERT_USER only, 5 minutes at most, no terminal, no forwarding"
}

step_identity() {
  vault policy write "$CERT_ROLE" "$REPO_ROOT/vault/ssh-cert.hcl" >/dev/null
  vault write "auth/approle/role/$CERT_ROLE" \
      token_policies="$CERT_ROLE" \
      token_no_default_policy=true \
      token_ttl="10m" \
      token_max_ttl="10m" \
      bind_secret_id=true \
      secret_id_ttl="10m" \
      secret_id_num_uses=1 >/dev/null
  ok "AppRole '$CERT_ROLE': asks for a signature, reads no secret, 10 minutes"
}

# After week 4 the lab runs as the operator, who has to start a run of the new
# AppRole. A policy on the operator's identity counts from the next request on,
# so nobody has to log in again.
step_operator() {
  local accessor entity
  accessor="$(vault auth list -format=json | jq -r '."userpass/".accessor // empty')"
  if [[ -z "$accessor" ]]; then
    skip "no operator yet (week 4.3). The root token starts the runs until then"
    return
  fi
  vault policy write ssh-cert-operator "$REPO_ROOT/vault/ssh-cert-operator.hcl" >/dev/null
  entity="$(vault write -format=json identity/lookup/entity \
              alias_name="$OPERATOR_USERPASS_USER" alias_mount_accessor="$accessor" \
            | jq -r '.data.id // empty')"
  [[ -n "$entity" ]] || die "the operator has never logged in. Run:  source ./scripts/operator-env.sh"
  vault write "identity/entity/id/$entity" policies=ssh-cert-operator >/dev/null
  ok "the operator may start runs of '$CERT_ROLE'. operator-policy is unchanged"
}

main() {
  require_cmd vault jq ssh-keygen
  require_token
  banner "Bonus — Vault signs SSH keys"
  vault token lookup -format=json | jq -e '.data.policies | index("root")' >/dev/null \
    || die "this needs the root token, once. The way to one:  make recover-root"
  step_engine
  step_role
  step_identity
  step_operator
  printf '\n'
  log "Next:  make cert-server   then   make cert-run"
}

main "$@"
