#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/lib/ssh-cert.sh — the names of the certificate bonus. SOURCE this.
# ══════════════════════════════════════════════════════════════════
# shellcheck shell=bash
# Variables here are consumed by the scripts that source this file.
# shellcheck disable=SC2034

SSH_CA="ssh-ca"                      # the secrets engine that signs
CERT_ROLE="ansible-cert"             # the AppRole of one run, and its policy
CERT_HOST="vault-lab-cert-target"    # the server, made by terraform/cert-server
CERT_USER="deploy"
CERT_PORT="2223"

# cert_secret_id: one SecretID for one run. It travels in a wrapper that opens
# once, so a stolen copy is noticed. It works once, for ten minutes.
cert_secret_id() {
  local wrap
  wrap="$(vault write -f -wrap-ttl=60s -field=wrapping_token \
            "auth/approle/role/$CERT_ROLE/secret-id")" || return 1
  VAULT_TOKEN="$wrap" vault unwrap -field=secret_id
}

cert_role_id() { vault read -field=role_id "auth/approle/role/$CERT_ROLE/role-id"; }

# new_key: a key pair in the ssh-agent of this shell; prints the public half.
# The private half goes through a pipe into the agent and is never in a file.
new_key() {
  ssh-add -q -D 2>/dev/null
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
    | ssh-add -q -t 300 - 2>/dev/null || return 1
  ssh-add -L | cut -d' ' -f1,2
}

# cert_server_running and the server's log, both through Docker.
cert_server_running() {
  [[ "$(docker inspect -f '{{.State.Running}}' "$CERT_HOST" 2>/dev/null)" == "true" ]]
}
cert_server_log() { docker exec "$CERT_HOST" tail -n "${1:-40}" /config/logs/openssh/current; }
