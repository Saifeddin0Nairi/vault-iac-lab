#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/configure-github-oidc.sh — bonus: let GitHub Actions log in.
#
#   ./scripts/configure-github-oidc.sh        needs the root token
#
# An AppRole on GitHub would need a SecretID stored in the repository's
# settings: one more secret to protect and to rotate. GitHub can instead sign
# an identity token for every job (OIDC). It says which repository, which
# branch and which run is asking, and it expires within minutes. Vault checks
# the signature with GitHub's public keys, so there is no secret to store.
#
# What this creates:
#   auth/github                    a jwt auth method that trusts one issuer
#   auth/github/role/terraform     this repository, its main branch, the
#                                  audience below -> tf-policy for 10 minutes
#
# tf-policy is the policy Terraform already has on a laptop. The pipeline gets
# the same rights and nothing more: the private key and the sudo password stay
# out of reach.
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/github-oidc.sh
source "$SCRIPT_DIR/lib/github-oidc.sh"

step_method() {
  if vault auth list -format=json | jq -e '."github/"' >/dev/null 2>&1; then
    skip "jwt auth method already enabled at auth/github"
  else
    vault auth enable -path=github -description="GitHub Actions identity tokens" jwt >/dev/null
    ok "jwt auth method enabled at auth/github"
  fi

  # Vault downloads GitHub's public keys from this address now and again
  # whenever GitHub rotates them. No key is copied here by hand.
  vault write auth/github/config \
      oidc_discovery_url="$GITHUB_ISSUER" \
      bound_issuer="$GITHUB_ISSUER" >/dev/null
  ok "trusted issuer: $GITHUB_ISSUER"
}

step_role() {
  github_role "$TRUSTED_REF" | vault write auth/github/role/terraform - >/dev/null
  ok "role 'terraform' -> [tf-policy]  ttl=10m"
  log "    repository : $TRUSTED_REPOSITORY"
  log "    branch     : $TRUSTED_REF"
  log "    audience   : $AUDIENCE"
}

main() {
  require_cmd vault jq
  require_token
  banner "Bonus — GitHub Actions logs in with its own identity"
  vault policy read tf-policy >/dev/null 2>&1 || die "tf-policy is missing. Run:  ./scripts/configure.sh"
  step_method
  step_role
  printf '\n'
  log "Next, inside a GitHub Actions job:  ./scripts/verify-github-oidc.sh"
}

main "$@"
