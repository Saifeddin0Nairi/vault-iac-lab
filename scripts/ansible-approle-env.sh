#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/ansible-approle-env.sh — SOURCE this, do not execute it.
#
#   source ./scripts/ansible-approle-env.sh              -> ansible role
#   source ./scripts/ansible-approle-env.sh terraform    -> for the deny-demo
#
# Sibling of tf-approle-env.sh. Mints ONE response-wrapped SecretID for the
# named AppRole, unwraps it, and exports:
#
#   VAULT_LAB_ADDR        where the playbook should talk to Vault
#   VAULT_LAB_ROLE_ID     the RoleID   (stable identifier, low sensitivity)
#   VAULT_LAB_SECRET_ID   the SecretID (the actual credential)
#
# For the ansible role it also starts a DEDICATED ssh-agent and exports
# SSH_AUTH_SOCK / SSH_AGENT_PID / VAULT_LAB_AGENT_PID. The playbook loads
# the deploy key into that agent from Vault, on stdin, with a 15-minute
# lifetime — the key is never written to a file. See docs §7.
#
# ONE SOURCE = ONE ansible-playbook RUN. Phase 1 set secret_id_num_uses=1.
# The playbook performs exactly one auth/approle/login; a second run needs
# a second SecretID, so re-source this before every invocation. Exactly the
# rule tf-approle-env.sh states for terraform, for exactly the same reason.
#
# The SecretID never touches disk and never enters argv or shell history:
# it is assigned by command substitution and lives only in this shell's
# environment (/proc/<pid>/environ, mode 0400 — threat-model row 5).
#
# Requires: source ~/.vault-lab/env.sh
# ══════════════════════════════════════════════════════════════════
# shellcheck shell=bash

# Refuse to run as a subprocess: exports from a subprocess reach nobody.
if ! (return 0 2>/dev/null); then
  printf 'ansible-approle-env.sh must be SOURCED, not executed:\n\n    source ./scripts/ansible-approle-env.sh\n\n' >&2
  exit 1
fi

ANS_APPROLE_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$ANS_APPROLE_SCRIPT_DIR/lib/common.sh"

# Never `die` in here — this runs inside your interactive shell and `exit`
# would close it.
ansible_approle_env() {
  local role="${1:-$ANSIBLE_APPROLE}"
  local role_file role_id wrap secret_id

  if [[ "$role" != "ansible" && "$role" != "terraform" ]]; then
    warn "unknown role '$role'. Use 'ansible' (default) or 'terraform'."
    return 1
  fi

  if [[ -z "${VAULT_TOKEN:-}" ]]; then
    warn "VAULT_TOKEN is not set. Run:  source $ENV_FILE"
    return 1
  fi

  role_file="$APPROLE_DIR/${role}.role_id"
  if [[ ! -s "$role_file" ]]; then
    warn "$role_file is missing. Run:  ./scripts/configure.sh"
    return 1
  fi
  role_id="$(cat "$role_file")"

  # Response wrapping: the SecretID is never returned to this process in the
  # clear. What comes back is a single-use token exchangeable for it exactly
  # once. A failed unwrap is a DETECTED interception, not a silent one.
  if ! wrap="$(vault write -f -wrap-ttl=120s -field=wrapping_token \
                 "auth/approle/role/${role}/secret-id" 2>&1)"; then
    warn "could not mint a SecretID for '${role}':"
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

  export VAULT_LAB_ADDR="$VAULT_ADDR"
  export VAULT_LAB_ROLE_ID="$role_id"
  export VAULT_LAB_SECRET_ID="$secret_id"
  secret_id=""

  ok "VAULT_LAB_ROLE_ID=$(fp "$VAULT_LAB_ROLE_ID")  VAULT_LAB_SECRET_ID=<set, single-use, 10m>  role=${role}"

  if [[ "$role" == "terraform" ]]; then
    log "    for the must-fail only:  make ansible-deny"
    log "    no ssh-agent started — the deny-demo never connects to a host"
    return 0
  fi

  ansible_lab_agent || return 1

  log "    ONE playbook run per source. Re-source before the next one."
  log "    never run ansible-playbook with ANSIBLE_LOG_PATH set while this is exported"
  return 0
}

# A DEDICATED agent, so that PLAY 3's `ssh-add -D` can never touch the keys
# in your personal agent. If one from a previous source is still alive it is
# reused rather than leaking a new process on every source.
ansible_lab_agent() {
  if [[ -n "${VAULT_LAB_AGENT_PID:-}" ]] && kill -0 "$VAULT_LAB_AGENT_PID" 2>/dev/null \
     && [[ -n "${SSH_AUTH_SOCK:-}" && -S "${SSH_AUTH_SOCK}" ]]; then
    ok "reusing lab ssh-agent pid $VAULT_LAB_AGENT_PID"
    return 0
  fi

  command -v ssh-agent >/dev/null 2>&1 || {
    warn "ssh-agent not found: sudo apt-get install -y openssh-client"
    return 1
  }

  if [[ -n "${SSH_AUTH_SOCK:-}" ]]; then
    warn "replacing SSH_AUTH_SOCK in THIS SHELL ONLY with a throwaway lab agent."
    warn "Your own agent keeps running; open a new shell to get it back."
  fi

  local agent_out
  agent_out="$(ssh-agent -s)" || { warn "ssh-agent failed to start"; return 1; }
  eval "$agent_out" >/dev/null
  export VAULT_LAB_AGENT_PID="${SSH_AGENT_PID:-}"

  [[ -n "${SSH_AUTH_SOCK:-}" && -S "$SSH_AUTH_SOCK" ]] || {
    warn "ssh-agent started but SSH_AUTH_SOCK is not a socket"
    return 1
  }

  # Keep the lab's host keys out of ~/.ssh/known_hosts. ansible/ansible.cfg
  # points ssh at this file; create it now so the first connection does not
  # fail on a missing directory.
  ( umask 077; mkdir -p "$VAULT_LAB_HOME"; : >> "$LAB_KNOWN_HOSTS" )
  chmod 600 "$LAB_KNOWN_HOSTS" 2>/dev/null || true

  ok "lab ssh-agent pid $VAULT_LAB_AGENT_PID  (empty — the playbook loads the key from Vault)"
  log "    stop it when you are done:  make ansible-agent-stop"
  return 0
}

# Propagate the real status. A sourced file returns the status of its LAST
# command, so a bare `unset` on the final line would make every failure look
# like success to `source ... && make ansible-run`.
if ansible_approle_env "$@"; then
  unset ANS_APPROLE_SCRIPT_DIR
  true
else
  unset ANS_APPROLE_SCRIPT_DIR
  false
fi
