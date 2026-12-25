#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/cert-server.sh — bonus: the server that trusts Vault's signature.
#
#   ./scripts/cert-server.sh           create it, or switch it on again
#   ./scripts/cert-server.sh --down    remove it
#
# Terraform makes the container (terraform/cert-server). This script gives it
# the public half of Vault's signing key, waits until SSH answers, and notes
# the server's own key, so that the first login already knows whom it talks to.
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/ssh-cert.sh
source "$SCRIPT_DIR/lib/ssh-cert.sh"

MODULE="$REPO_ROOT/terraform/cert-server"

forget_server() {
  lab_home_init
  : >> "$LAB_KNOWN_HOSTS"
  ssh-keygen -q -R "[127.0.0.1]:$CERT_PORT" -f "$LAB_KNOWN_HOSTS" >/dev/null 2>&1 || true
  rm -f "$LAB_KNOWN_HOSTS.old"
}

# The provider is downloaded once. After that, neither command needs the Internet.
terraform_ready() {
  terraform -chdir="$MODULE" validate >/dev/null 2>&1 \
    || terraform -chdir="$MODULE" init -input=false >/dev/null \
    || die "terraform init failed in terraform/cert-server"
}

up() {
  local try
  TF_VAR_ca_public_key="$(vault read -field=public_key "$SSH_CA/config/ca" 2>/dev/null)" \
    || die "Vault has no signing key yet. Run:  make cert-ca"
  export TF_VAR_ca_public_key

  terraform_ready
  # Off since the last demo? Start it: Terraform replaces a container that is stopped.
  docker start "$CERT_HOST" >/dev/null 2>&1 || true
  terraform -chdir="$MODULE" apply -input=false -auto-approve

  # The first start installs python3, so SSH can take a moment.
  for try in {1..60}; do
    ssh-keyscan -T 2 -p "$CERT_PORT" -t ed25519 127.0.0.1 2>/dev/null | grep ed25519 >/dev/null && break
    (( try < 60 )) || die "the server does not answer. Look at:  docker logs $CERT_HOST"
    sleep 1
  done

  # The server's key comes through Docker, not over the network it protects.
  forget_server
  docker exec "$CERT_HOST" cat /config/ssh_host_keys/ssh_host_ed25519_key.pub \
    | awk -v h="[127.0.0.1]:$CERT_PORT" '{print h, $1, $2}' >> "$LAB_KNOWN_HOSTS"

  printf '\n'
  ok "$CERT_HOST answers on 127.0.0.1:$CERT_PORT"
  log "    keys stored for users : $(docker exec "$CERT_HOST" sh -c 'grep -c . /config/.ssh/authorized_keys' || true)"
  log "    trusted signer        : $(docker exec "$CERT_HOST" cat /config/sshd/vault-ca.pub | ssh-keygen -lf - | cut -d' ' -f2)"
}

down() {
  terraform_ready
  TF_VAR_ca_public_key="ssh-ed25519 unused" terraform -chdir="$MODULE" destroy -input=false -auto-approve
  forget_server
  ok "the server is gone. The signing key stays in Vault"
}

main() {
  require_cmd docker terraform ssh-keyscan ssh-keygen
  require_docker
  case "${1:-}" in
    "")     require_cmd vault; require_token; banner "Bonus — a server that trusts Vault's signature"; up ;;
    --down) down ;;
    *)      die "usage: ./scripts/cert-server.sh [--down]" ;;
  esac
}

main "$@"
