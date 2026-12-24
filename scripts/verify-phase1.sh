#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/verify-phase1.sh
#
# Three checks. CHECK 3 MUST FAIL — that failure is the deliverable.
#   CHECK 1  terraform AppRole reads secret/db/creds          -> expect success
#   CHECK 2  ansible   AppRole reads secret/ssh/deploy        -> expect success
#   CHECK 3  terraform AppRole reads secret/ssh/deploy        -> expect 403
#
# Exit 0 only if all three behave as specified.
# Requires: source ~/.vault-lab/env.sh
# ══════════════════════════════════════════════════════════════════
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

RC=0
pass() { printf '%s  PASS%s  %s\n' "$C_OK"  "$C_RESET" "$*"; }
fail() { printf '%s  FAIL%s  %s\n' "$C_ERR" "$C_RESET" "$*"; RC=1; }

# ── mint short-lived credentials for both roles ───────────────────
login_as() {
  local role="$1" role_id secret_id
  role_id="$(vault read -field=role_id "auth/approle/role/${role}/role-id")"
  secret_id="$(vault write -f -field=secret_id "auth/approle/role/${role}/secret-id")"
  vault write -field=token auth/approle/login \
      role_id="$role_id" secret_id="$secret_id"
}

main() {
  require_cmd vault jq
  require_token

  banner "Phase 1 — verification"

  # Fail fast and readably. A sealed Vault answers 503 to everything, which
  # otherwise shows up as three confusing API errors before the first check.
  if ! seal_status_json >/dev/null 2>&1; then
    warn "no Vault API at $VAULT_ADDR — the container is not running."
    die  "start it:  ./scripts/bootstrap.sh --auto-unseal"
  fi
  if vault_sealed; then
    warn "Vault is SEALED. This is normal after a restart — the file backend"
    warn "persists the encrypted data but never the master key."
    die  "unseal it:  ./scripts/bootstrap.sh --auto-unseal  &&  source $ENV_FILE"
  fi

  log "Minting single-use SecretIDs and 60m tokens for both roles"
  local TF_TOKEN ANS_TOKEN
  TF_TOKEN="$(login_as terraform)"  || die "terraform AppRole login failed"
  ANS_TOKEN="$(login_as ansible)"   || die "ansible AppRole login failed"
  ok "terraform token $(fp "$TF_TOKEN")   ansible token $(fp "$ANS_TOKEN")"
  printf '\n'

  # ── CHECK 1 ─────────────────────────────────────────────────────
  hr; printf '  CHECK 1 — terraform reads its OWN secret\n'; hr
  local scope user
  scope="$(VAULT_TOKEN="$TF_TOKEN" vault token lookup -format=json \
           | jq -c '{policies: .data.policies, ttl: .data.ttl, type: .data.type}')"
  printf '    token scope: %s\n' "$scope"

  if user="$(VAULT_TOKEN="$TF_TOKEN" vault kv get -field=username secret/db/creds 2>&1)"; then
    printf '    username: %s   (password read OK, deliberately not printed)\n' "$user"
    if VAULT_TOKEN="$TF_TOKEN" vault kv get -field=password secret/db/creds >/dev/null 2>&1; then
      pass "terraform can read secret/db/creds"
    else
      fail "terraform could not read the password field"
    fi
  else
    printf '%s\n' "$user" | sed 's/^/    /'
    fail "terraform could NOT read secret/db/creds"
  fi
  printf '\n'

  # ── CHECK 2 ─────────────────────────────────────────────────────
  hr; printf '  CHECK 2 — ansible reads its OWN secret (without printing it)\n'; hr
  local tmpkey fpr
  tmpkey="$(mktemp "${TMPDIR:-/tmp}/deploykey.XXXXXX")"
  chmod 600 "$tmpkey"
  if VAULT_TOKEN="$ANS_TOKEN" vault kv get -field=private_key secret/ssh/deploy > "$tmpkey" 2>/dev/null \
     && [[ -s "$tmpkey" ]]; then
    fpr="$(ssh-keygen -lf "$tmpkey" 2>/dev/null || echo 'unreadable')"
    printf '    fingerprint: %s\n' "$fpr"
    if [[ "$fpr" == "unreadable" ]]; then
      fail "key retrieved but does not parse — check trailing-newline handling"
    else
      pass "ansible can read secret/ssh/deploy, key is byte-intact"
    fi
  else
    fail "ansible could NOT read secret/ssh/deploy"
  fi
  shred -u "$tmpkey" 2>/dev/null || rm -f "$tmpkey"
  printf '\n'

  # ── CHECK 3 — MUST FAIL ─────────────────────────────────────────
  hr; printf '  CHECK 3 — terraform reads the ANSIBLE path  (MUST FAIL)\n'; hr
  local out code
  out="$(VAULT_TOKEN="$TF_TOKEN" vault kv get secret/ssh/deploy 2>&1)"; code=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  printf '    exit code: %s\n' "$code"

  if (( code == 0 )); then
    fail "LEAST PRIVILEGE IS BROKEN — the terraform token READ the ansible path."
    fail "Check: vault read auth/approle/role/terraform  (token_policies must be [tf-policy])"
  elif printf '%s' "$out" | grep 'permission denied' >/dev/null; then
    pass "denied with 403 permission denied — least privilege holds"
  else
    fail "command failed, but not with 'permission denied'. Read the error above; this is probably a connectivity or path problem, not a policy proof."
  fi
  printf '\n'

  # ── corroboration: the same fact, non-destructively ─────────────
  hr; printf '  Capabilities, from each token'"'"'s own point of view\n'; hr
  printf '    tf  -> secret/data/db/creds   : %s\n' \
    "$(VAULT_TOKEN="$TF_TOKEN"  vault token capabilities secret/data/db/creds   2>/dev/null || echo '?')"
  printf '    tf  -> secret/data/ssh/deploy : %s\n' \
    "$(VAULT_TOKEN="$TF_TOKEN"  vault token capabilities secret/data/ssh/deploy 2>/dev/null || echo '?')"
  printf '    ans -> secret/data/ssh/deploy : %s\n' \
    "$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities secret/data/ssh/deploy 2>/dev/null || echo '?')"
  printf '    ans -> secret/data/db/creds   : %s\n' \
    "$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities secret/data/db/creds   2>/dev/null || echo '?')"
  printf '\n'

  # ── the same denial, as your SOC would see it ───────────────────
  hr; printf '  Audit trail — this JSON line is your SIEM detection rule\n'; hr
  compose exec -T vault sh -c 'tail -n 40 /vault/logs/audit.log' 2>/dev/null \
    | jq -c 'select(.type=="response" and .error != null)
             | {time, path: .request.path, policies: .auth.policies, error}' 2>/dev/null \
    | tail -n 1 | sed 's/^/    /' \
    || warn "could not read the audit log — is the file audit device enabled?"
  printf '\n'

  # ── clean up ────────────────────────────────────────────────────
  VAULT_TOKEN="$TF_TOKEN"  vault token revoke -self >/dev/null 2>&1 || true
  VAULT_TOKEN="$ANS_TOKEN" vault token revoke -self >/dev/null 2>&1 || true
  ok "both AppRole tokens revoked"

  printf '\n'
  if (( RC == 0 )); then
    banner "PHASE 1 VERIFIED — both roles scoped, cross-read denied"
  else
    banner "PHASE 1 FAILED — see FAIL lines above"
  fi
  return $RC
}

main "$@"
