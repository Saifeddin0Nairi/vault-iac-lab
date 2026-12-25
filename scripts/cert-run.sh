#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/cert-run.sh — bonus: one Ansible run with a signed key.
#
#   ./scripts/cert-run.sh
#
# Gives ansible/playbooks/ssh-cert.yml what it needs and takes it away again:
# one SecretID that works once, and an ssh-agent that ends with this script.
# Ansible does not see the operator's token. It has its own identity, which can
# ask for a signature and reads no secret.
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/ssh-cert.sh
source "$SCRIPT_DIR/lib/ssh-cert.sh"

CERT_FILE="$(mktemp)"
clean_up() {
  rm -f "$CERT_FILE"
  [[ -z "${SSH_AGENT_PID:-}" ]] || ssh-agent -k >/dev/null 2>&1 || true
}
trap clean_up EXIT
unset SSH_AUTH_SOCK SSH_AGENT_PID

main() {
  require_cmd vault ansible-playbook ssh-agent ssh-add ssh-keygen openssl
  require_docker
  require_token
  cert_server_running || die "$CERT_HOST is not running. Run:  make cert-server"

  VAULT_LAB_ROLE_ID="$(cert_role_id)" || die "no AppRole '$CERT_ROLE'. Run:  make cert-ca"
  VAULT_LAB_SECRET_ID="$(cert_secret_id)" || die "could not get a SecretID for '$CERT_ROLE'"
  export VAULT_LAB_ADDR="$VAULT_ADDR" VAULT_LAB_ROLE_ID VAULT_LAB_SECRET_ID CERT_FILE
  ok "one SecretID for '$CERT_ROLE': works once, for 10 minutes"

  eval "$(ssh-agent -s)" >/dev/null
  ok "an empty ssh-agent for this run only"

  cd "$REPO_ROOT/ansible"
  env -u VAULT_TOKEN ansible-playbook -i inventory/cert.ini playbooks/ssh-cert.yml
}

main "$@"
