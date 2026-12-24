#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/verify-github-oidc.sh — bonus checks, inside a GitHub Actions job.
#
#   CHECK 1  this job logs in to Vault with no stored secret   -> success
#   CHECK 2  it reads what Terraform may read                  -> success
#   CHECK 3  it asks for Ansible's private key                 -> expect 403
#   CHECK 4  a token made for another audience                 -> expect refusal
#   CHECK 5  this branch asks for a role of another branch     -> expect refusal
#   CHECK 6  a token whose repository was changed              -> expect refusal
#
# CHECKs 3 to 6 MUST FAIL. Exit 0 only if all six behave as specified.
# Requires: ./scripts/configure-github-oidc.sh, the root token (CHECK 5 needs a
# second role), and a job with the id-token: write permission.
# ══════════════════════════════════════════════════════════════════
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/github-oidc.sh
source "$SCRIPT_DIR/lib/github-oidc.sh"

RC=0
pass()  { printf '%s  PASS%s  %s\n' "$C_OK"  "$C_RESET" "$*"; }
fail()  { printf '%s  FAIL%s  %s\n' "$C_ERR" "$C_RESET" "$*"; RC=1; }
show()  { printf '%s\n' "$1" | sed 's/^/    /'; }
check() { printf '\n'; hr; printf '  CHECK %s\n' "$*"; hr; }

# refused <reason> <role> <token>: Vault must say no, and for that reason.
refused() {
  local reason="$1" out
  if out="$(github_login "$2" "$3")"; then
    VAULT_TOKEN="$(jq -r '.auth.client_token' <<<"$out")" vault token revoke -self >/dev/null 2>&1
    fail "THE LOGIN WAS ACCEPTED, and it has to be refused"
    return
  fi
  grep -E '^\* |Code:' <<<"$out" | sed 's/^/    /'
  if grep -qi -- "$reason" <<<"$out"; then pass "login refused: $reason"
  else fail "refused, but not because of: $reason"; fi
}

main() {
  require_cmd vault jq curl
  require_token
  [[ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ]] \
    || die "no identity token here. Run this in a GitHub Actions job that has id-token: write."
  banner "Bonus — GitHub Actions logs in to Vault"

  local jwt out token
  jwt="$(github_token "$AUDIENCE")" || die "GitHub did not give an identity token"
  printf '  What GitHub signed for this job, valid for a few minutes:\n'
  claims "$jwt" | jq '{iss, aud, sub, repository, ref, run_id}' | sed 's/^/    /'

  check "1 — this job logs in, and no secret is stored on GitHub"
  out="$(github_login terraform "$jwt")" \
    || { show "$out"; fail "the login was refused"; return "$RC"; }
  token="$(jq -r '.auth.client_token' <<<"$out")"
  jq -c '.auth | {policies, ttl: .lease_duration, metadata}' <<<"$out" | sed 's/^/    /'
  if jq -e '.auth | .policies == ["default", "tf-policy"] and .lease_duration <= 600' <<<"$out" >/dev/null; then
    pass "logged in with Terraform's policy only, for 10 minutes"
  else
    fail "the token has other rights, or lives longer, than planned"
  fi

  check "2 — the pipeline reads what Terraform may read"
  if out="$(VAULT_TOKEN="$token" vault kv get -field=username secret/db/creds 2>&1)"; then
    printf '    username: %s   (password not printed)\n' "$out"
    pass "secret/db/creds is readable"
  else
    show "$out"; fail "secret/db/creds could not be read"
  fi

  check "3 — the pipeline asks for Ansible's private key  (MUST FAIL)"
  if out="$(VAULT_TOKEN="$token" vault kv get secret/ssh/deploy 2>&1)"; then
    fail "LEAST PRIVILEGE IS BROKEN — the pipeline read the private key"
  elif grep -q 'permission denied' <<<"$out"; then
    grep -E 'Code|\*' <<<"$out" | sed 's/^/    /'
    pass "denied with 403 permission denied"
  else
    show "$out"; fail "it failed, but not with 'permission denied'"
  fi

  check "4 — a token made for another service  (MUST FAIL)"
  refused "audience" terraform "$(github_token "https://github.com/${TRUSTED_REPOSITORY%/*}")"

  check "5 — this branch asks for a role of another branch  (MUST FAIL)"
  github_role "refs/heads/release" | vault write auth/github/role/release-only - >/dev/null
  refused 'claim "ref"' release-only "$jwt"
  vault delete auth/github/role/release-only >/dev/null

  check "6 — a copy of the repository changes its name in the token  (MUST FAIL)"
  local forged
  forged="$(claims "$jwt" | jq -c '.repository = "someone/vault-iac-lab"' | base64 -w0 | tr '/+' '_-' | tr -d '=')"
  refused "signature" terraform "${jwt%%.*}.${forged}.${jwt##*.}"

  printf '\n'; hr; printf '  Audit log — the run, the commit and the person behind each request\n'; hr
  compose exec -T vault sh -c 'tail -n 60 /vault/logs/audit.log' 2>/dev/null \
    | jq -c 'select(.type == "response" and .auth.metadata.run_id != null)
             | select(.request.path | startswith("secret/data/"))
             | {path: .request.path, run_id: .auth.metadata.run_id, sha: .auth.metadata.sha[0:7],
                actor: .auth.metadata.actor, error: (.error // "none" | gsub("\\s+"; " "))}' 2>/dev/null \
    | tail -n 2 | sed 's/^/    /'

  VAULT_TOKEN="$token" vault token revoke -self >/dev/null 2>&1
  printf '\n'
  ok "the pipeline's token is revoked"
  printf '\n'
  if (( RC == 0 )); then banner "GITHUB LOGIN VERIFIED — no stored secret, one repository, one branch"
  else banner "GITHUB LOGIN FAILED — see FAIL lines above"; fi
  return "$RC"
}

main "$@"
