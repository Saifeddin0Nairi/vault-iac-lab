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
(( KEEP_KEYS )) || warn "It also shreds $VAULT_LAB_HOME (unseal shares, root token, RoleIDs)."
printf '\n  Type DESTROY to continue: '
read -r confirm < /dev/tty
[[ "$confirm" == "DESTROY" ]] || die "aborted"

compose down -v || true
ok "containers and volumes removed"

if (( KEEP_KEYS )); then
  skip "kept $VAULT_LAB_HOME (--keep-keys)"
else
  if [[ -d "$VAULT_LAB_HOME" ]]; then
    find "$VAULT_LAB_HOME" -type f -exec shred -u {} + 2>/dev/null || true
    rm -rf "$VAULT_LAB_HOME"
    ok "shredded $VAULT_LAB_HOME"
  fi
fi

printf '\n  Rebuild with:  ./scripts/bootstrap.sh && source %s && ./scripts/configure.sh\n\n' "$ENV_FILE"
