#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/tf-approle-env.sh — SOURCE this, do not execute it.
#
#   source ./scripts/tf-approle-env.sh
#
# Mints ONE response-wrapped SecretID for the "terraform" AppRole, unwraps
# it, and exports:
#
#   TF_VAR_vault_role_id     the RoleID   (stable identifier, low sensitivity)
#   TF_VAR_vault_secret_id   the SecretID (the actual credential)
#
# The SecretID is single-use (secret_id_num_uses=1, set in Phase 1) and lives
# 10 minutes. The unit is one WALK, not one command:
#
#   terraform plan                 1 walk  -> 1 login   OK
#   terraform apply tfplan         1 walk  -> 1 login   OK
#   terraform apply (no plan file) 2 walks -> 2 logins  SECOND ONE FAILS
#
# A bare apply runs a plan walk and an apply walk, and the ephemeral resource
# configures its own Vault client on each. The second login dies with
#   Code: 400. * invalid role or secret ID
# Use the plan-file workflow (make tf-plan && make tf-apply) and re-source this
# helper before EVERY terraform invocation.
#
# The value never touches disk and never enters argv or shell history: it is
# assigned by command substitution and lives only in this shell's environment
# (/proc/<pid>/environ, mode 0400, owner-only — threat-model row 5).
#
# Requires: source ~/.vault-lab/env.sh
# ══════════════════════════════════════════════════════════════════
# shellcheck shell=bash

# Refuse to run as a subprocess: exports from a subprocess reach nobody.
if ! (return 0 2>/dev/null); then
  printf 'tf-approle-env.sh must be SOURCED, not executed:\n\n    source ./scripts/tf-approle-env.sh\n\n' >&2
  exit 1
fi

TF_APPROLE_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$TF_APPROLE_SCRIPT_DIR/lib/common.sh"

# Never `die` here — this file runs inside your interactive shell and `exit`
# would close it.
tf_approle_env() {
  local role_file role_id wrap secret_id

  if [[ -z "${VAULT_TOKEN:-}" ]]; then
    warn "VAULT_TOKEN is not set. Run:  source $ENV_FILE"
    return 1
  fi

  role_file="$APPROLE_DIR/terraform.role_id"
  if [[ ! -s "$role_file" ]]; then
    warn "$role_file is missing. Run:  ./scripts/configure.sh"
    return 1
  fi
  role_id="$(cat "$role_file")"

  # Response wrapping: the SecretID is never returned to this process in the
  # clear. What comes back is a single-use token that can be exchanged for it
  # exactly once. If the unwrap fails, someone else already used it — which
  # is a detected interception, not a silent one.
  if ! wrap="$(vault write -f -wrap-ttl=120s -field=wrapping_token \
                 auth/approle/role/terraform/secret-id 2>&1)"; then
    warn "could not mint a SecretID:"
    printf '%s\n' "$wrap" | sed 's/^/    /' >&2
    return 1
  fi

  if ! secret_id="$(VAULT_TOKEN="$wrap" vault unwrap -field=secret_id 2>&1)"; then
    warn "unwrap failed — the wrapping token was already used or has expired:"
    printf '%s\n' "$secret_id" | sed 's/^/    /' >&2
    wrap=""
    return 1
  fi
  wrap=""

  export TF_VAR_vault_role_id="$role_id"
  export TF_VAR_vault_secret_id="$secret_id"
  secret_id=""

  ok "TF_VAR_vault_role_id=$(fp "$TF_VAR_vault_role_id")  TF_VAR_vault_secret_id=<set, single-use, 10m>"
  log "    run ONE terraform command, then:  unset TF_VAR_vault_secret_id"
  log "    never run terraform with TF_LOG=DEBUG while this is set — it logs request bodies"
  return 0
}

tf_approle_env
unset TF_APPROLE_SCRIPT_DIR
