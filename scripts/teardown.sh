#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/teardown.sh — destroy the lab Vault and its key material.
# Requires an explicit typed confirmation. There is no undo.
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

KEEP_KEYS=0
[[ "${1:-}" == "--keep-keys" ]] && KEEP_KEYS=1

banner "Teardown"
warn "This destroys the Vault storage volume. Every secret in it is gone."
warn "Phase 2: it destroys the PostgreSQL volume in the same command, and that"
warn "coupling is deliberate. database/rotate-root means Vault is the only holder"
warn "of vault_root's password — dropping one volume without the other leaves an"
warn "unmanageable database behind."
(( KEEP_KEYS )) || warn "It also shreds $VAULT_LAB_HOME (unseal shares, root token, RoleIDs)."

# The SSH target is managed by Terraform, not by compose, so `down -v` will not
# touch it. Destroying Vault first also destroys the credential Terraform needs
# in order to destroy anything, which would strand the container permanently.
if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -x 'vault-lab-ssh-target' >/dev/null; then
  warn "container 'vault-lab-ssh-target' exists and is Terraform-managed."
  warn "Destroy it FIRST, while Vault can still authenticate you:"
  printf '\n      make tf-destroy\n\n'
  warn "Continuing now will orphan it; clean up by hand with: docker rm -f vault-lab-ssh-target"
fi

printf '\n  Type DESTROY to continue: '
read -r confirm < /dev/tty
[[ "$confirm" == "DESTROY" ]] || die "aborted"

compose down -v || true
ok "containers and volumes removed (vault + postgres)"

# The second server of the bonus (make cert-server) needs no credential to go.
if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -x 'vault-lab-cert-target' >/dev/null; then
  docker rm -f -v vault-lab-cert-target >/dev/null
  ok "container removed (vault-lab-cert-target)"
fi

if [[ -f "$PG_ENV_FILE" ]]; then
  shred -u "$PG_ENV_FILE" 2>/dev/null || rm -f "$PG_ENV_FILE"
  ok "shredded $PG_ENV_FILE"
fi

# Terraform state is not key material, but the insecure-demo state holds a real
# password on purpose and must not survive the lab it belongs to.
find "$REPO_ROOT/terraform" -name 'terraform.tfstate*' -type f -print 2>/dev/null \
  | while read -r f; do
      shred -u "$f" 2>/dev/null || rm -f "$f"
      ok "shredded ${f#"$REPO_ROOT"/}"
    done

if (( KEEP_KEYS )); then
  skip "kept $VAULT_LAB_HOME (--keep-keys)"
else
  if [[ -d "$VAULT_LAB_HOME" ]]; then
    find "$VAULT_LAB_HOME" -type f -exec shred -u {} + 2>/dev/null || true
    rm -rf "$VAULT_LAB_HOME"
    ok "shredded $VAULT_LAB_HOME"
  fi
fi

printf '\n  Rebuild with:\n'
printf '    ./scripts/bootstrap.sh\n'
printf '    source %s\n' "$ENV_FILE"
printf '    ./scripts/configure.sh && ./scripts/configure-phase2.sh\n\n'
