#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/verify-phase2.sh
#
# Five checks. CHECK 4 MUST FAIL — that failure is the deliverable.
#
#   CHECK 1  terraform AppRole mints a DYNAMIC postgres login   -> 1h lease
#   CHECK 2  terraform AppRole reads secret/ssh/deploy-pub      -> allowed
#   CHECK 3  ansible   AppRole reads secret/ssh/deploy-pub      -> allowed
#   CHECK 4  terraform AppRole reads secret/ssh/deploy          -> 403
#   CHECK 5  terraform.tfstate holds no secret; insecure-demo's does
#
# Exit 0 only if all five behave as specified.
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
info() { printf '    %s\n' "$*"; }

TF_TOKEN=""
ANS_TOKEN=""
LEASE_ID=""
DYN_USER=""

login_as() {
  local role="$1" role_id secret_id
  role_id="$(vault read -field=role_id "auth/approle/role/${role}/role-id")"          || return 1
  secret_id="$(vault write -f -field=secret_id "auth/approle/role/${role}/secret-id")" || return 1
  vault write -field=token auth/approle/login role_id="$role_id" secret_id="$secret_id"
}

# ── CHECK 1 ───────────────────────────────────────────────────────
check_dynamic_credential() {
  hr; printf '  CHECK 1 — terraform mints a DYNAMIC postgres login with a 1h lease\n'; hr

  local creds ttl
  # The response holds a live password. It goes into a variable and is never
  # printed, never written to a file, and never passed as an argument.
  creds="$(VAULT_TOKEN="$TF_TOKEN" vault read -format=json "$VAULT_DB_CREDS_PATH" 2>&1)"
  if ! printf '%s' "$creds" | jq -e '.data.username' >/dev/null 2>&1; then
    printf '%s\n' "$creds" | sed 's/^/    /'
    fail "terraform could NOT read $VAULT_DB_CREDS_PATH"
    return
  fi

  LEASE_ID="$(printf '%s' "$creds"  | jq -r '.lease_id')"
  DYN_USER="$(printf '%s' "$creds"  | jq -r '.data.username')"
  ttl="$(printf '%s' "$creds"       | jq -r '.lease_duration')"

  info "lease_id       : $LEASE_ID"
  info "lease_duration : ${ttl}s"
  info "username       : $DYN_USER   (password read OK, deliberately not printed)"

  if [[ ! "$ttl" =~ ^[0-9]+$ ]]; then
    fail "lease_duration is '${ttl}', not a number — this response carries no lease at all"
  elif (( ttl < 3500 || ttl > 3700 )); then
    fail "lease_duration is ${ttl}s, expected ~3600. Check default_ttl on ${VAULT_DB_MOUNT}/roles/${VAULT_DB_ROLE}"
  fi

  if [[ -z "$LEASE_ID" || "$LEASE_ID" == "null" ]]; then
    fail "no lease_id in the response — the credential is not leased and Vault will never revoke it"
    LEASE_ID=""
    return
  fi

  # ── the lease, from Vault's own book-keeping ────────────────────
  printf '\n'
  info "\$ vault list sys/leases/lookup/${VAULT_DB_CREDS_PATH}"
  local leases
  leases="$(vault list "sys/leases/lookup/${VAULT_DB_CREDS_PATH}" 2>&1)"
  printf '%s\n' "$leases" | sed 's/^/      /'
  if printf '%s' "$leases" | grep "$(basename "$LEASE_ID")" >/dev/null; then
    pass "the lease is in sys/leases — Vault is tracking a credential it will revoke on its own"
  else
    fail "the lease minted above is not listed under sys/leases/lookup/${VAULT_DB_CREDS_PATH}"
  fi

  printf '\n'
  info "\$ vault lease lookup $LEASE_ID"
  vault lease lookup "$LEASE_ID" 2>&1 \
    | grep -E 'lease_id|ttl|issue_time|renewable' | sed 's/^/      /'

  # ── the same role, from PostgreSQL's point of view ──────────────
  printf '\n'
  local pgrow
  pgrow="$(pg_scalar "SELECT rolname || ' valid_until=' || COALESCE(rolvaliduntil::text,'none') FROM pg_roles WHERE rolname = '${DYN_USER}'")"
  if [[ -n "$pgrow" ]]; then
    info "pg_roles       : $pgrow"
    pass "the role exists in PostgreSQL and carries an expiry Vault set"
  else
    fail "no role named ${DYN_USER} in pg_roles — the creation statement did not run"
  fi

  # ── and it can actually log in ──────────────────────────────────
  # Username and password travel on stdin into a shell inside the container.
  # PGPASSWORD reaches psql's environment (/proc/<pid>/environ, 0400) but
  # never its argv (/proc/<pid>/cmdline, 0444, world-readable).
  # printf is a bash builtin, so the password never becomes a process argument.
  # SC2016 below is deliberate: $u and $p must expand in the CONTAINER's shell.
  local pg_whoami
  # shellcheck disable=SC2016
  pg_whoami="$(printf '%s\n%s\n' "$DYN_USER" "$(printf '%s' "$creds" | jq -r '.data.password')" \
            | compose exec -T postgres sh -c '
                read -r u; read -r p
                PGPASSWORD="$p" psql -h 127.0.0.1 -U "$u" -d appdb -tA \
                  -c "SELECT current_user" 2>&1' )"
  creds=""
  if [[ "$(printf '%s' "$pg_whoami" | tr -d '[:space:]')" == "$DYN_USER" ]]; then
    pass "the minted role can open a session — current_user = $DYN_USER"
    info "caveat: this connects to 127.0.0.1 from INSIDE the container, and the"
    info "official image's pg_hba trusts that (method=trust in the log). It proves"
    info "the role is usable, not that the password is. Terraform connecting from"
    info "WSL over the docker bridge hits the scram rule — that is the auth proof."
  else
    info "psql said: $pg_whoami"
    fail "the minted credential could not authenticate against PostgreSQL"
  fi
  printf '\n'
}

# ── CHECK 2 / 3 ───────────────────────────────────────────────────
check_can_read_pub() {
  local label="$1" token="$2"
  local pub tmp fpr
  if ! pub="$(VAULT_TOKEN="$token" vault kv get -field=public_key secret/ssh/deploy-pub 2>&1)"; then
    printf '%s\n' "$pub" | sed 's/^/    /'
    fail "$label could NOT read secret/ssh/deploy-pub"
    return
  fi

  tmp="$(mktemp "${TMPDIR:-/tmp}/pub.XXXXXX")"; chmod 600 "$tmp"
  printf '%s\n' "$pub" > "$tmp"
  fpr="$(ssh-keygen -lf "$tmp" 2>/dev/null || echo 'unreadable')"
  rm -f "$tmp"

  info "fingerprint: $fpr"
  if [[ "$fpr" == "unreadable" ]]; then
    fail "$label read the value but it does not parse as an SSH public key"
  else
    pass "$label can read secret/ssh/deploy-pub"
  fi
}

# ── CHECK 5 ───────────────────────────────────────────────────────
# Two state files, two opposite expectations. Absence of either is reported,
# not silently passed: an unrun demo proves nothing.
# Exactly the grep the write-up asks you to run, with the values stripped so
# this script never prints a credential even when it finds one.
state_secret_hits() {
  grep -Eo '"(password|private_key)"[[:space:]]*:[[:space:]]*"[^"]+"' "$1" 2>/dev/null \
    | sed -E 's/^"([^"]+)".*/\1/' | sort -u | tr '\n' ' '
}

check_state() {
  hr; printf '  CHECK 5 — what each terraform.tfstate actually contains\n'; hr

  local good="$REPO_ROOT/terraform/terraform.tfstate"
  local bad="$REPO_ROOT/terraform/insecure-demo/terraform.tfstate"
  local hits

  if [[ -f "$good" ]]; then
    hits="$(state_secret_hits "$good")"
    if [[ -z "$hits" ]]; then
      pass "terraform/terraform.tfstate holds no password or private_key field"
    else
      fail "terraform/terraform.tfstate contains: $hits  — the ephemeral block is not doing its job"
    fi
  else
    warn "terraform/terraform.tfstate not found — run 'make tf-apply' first (CHECK 5a skipped)"
  fi

  if [[ -f "$bad" ]]; then
    hits="$(state_secret_hits "$bad")"
    if [[ -n "$hits" ]]; then
      pass "insecure-demo state DOES contain: $hits  — the control group leaks, as designed"
      warn "that file holds a real password in cleartext. Destroy it: make tf-insecure-clean"
    else
      fail "insecure-demo state has no secret in it — did the apply actually run?"
    fi
  else
    warn "terraform/insecure-demo/terraform.tfstate not found — run 'make tf-insecure' to see the contrast (CHECK 5b skipped)"
  fi
  printf '\n'
}

cleanup() {
  [[ -n "$LEASE_ID"  ]] && vault lease revoke "$LEASE_ID" >/dev/null 2>&1
  [[ -n "$TF_TOKEN"  ]] && VAULT_TOKEN="$TF_TOKEN"  vault token revoke -self >/dev/null 2>&1
  [[ -n "$ANS_TOKEN" ]] && VAULT_TOKEN="$ANS_TOKEN" vault token revoke -self >/dev/null 2>&1
  return 0
}
trap cleanup EXIT

main() {
  require_cmd vault jq docker ssh-keygen
  require_token
  require_docker

  banner "Phase 2 — verification"

  # Fail fast and readably. A sealed Vault answers 503 to everything, which
  # otherwise shows up as a wall of confusing API errors before the first check.
  if ! seal_status_json >/dev/null 2>&1; then
    warn "no Vault API at $VAULT_ADDR — the container is not running."
    die  "start it:  ./scripts/bootstrap.sh --auto-unseal"
  fi
  if vault_sealed; then
    warn "Vault is SEALED. This is normal after a restart — the file backend"
    warn "persists the encrypted data but never the master key."
    die  "unseal it:  ./scripts/bootstrap.sh --auto-unseal  &&  source $ENV_FILE"
  fi

  vault_db_role_exists \
    || die "${VAULT_DB_MOUNT}/roles/${VAULT_DB_ROLE} does not exist. Run: ./scripts/configure-phase2.sh"
  pg_ready \
    || die "postgres is not answering. Run: ./scripts/configure-phase2.sh"

  log "Minting single-use SecretIDs and 60m tokens for both roles"
  TF_TOKEN="$(login_as terraform)"  || die "terraform AppRole login failed"
  ANS_TOKEN="$(login_as ansible)"   || die "ansible AppRole login failed"
  ok "terraform token $(fp "$TF_TOKEN")   ansible token $(fp "$ANS_TOKEN")"
  printf '\n'

  check_dynamic_credential

  hr; printf '  CHECK 2 — terraform reads the PUBLIC half of the deploy key\n'; hr
  check_can_read_pub "terraform" "$TF_TOKEN"
  printf '\n'

  hr; printf '  CHECK 3 — ansible reads the SAME public key from the SAME path\n'; hr
  check_can_read_pub "ansible" "$ANS_TOKEN"
  info "one path, one source of truth. Phase 4 rewrites it once and both sides follow."
  printf '\n'

  # ── CHECK 4 — MUST FAIL ─────────────────────────────────────────
  hr; printf '  CHECK 4 — terraform reads the PRIVATE key  (MUST FAIL)\n'; hr
  local out code
  out="$(VAULT_TOKEN="$TF_TOKEN" vault kv get secret/ssh/deploy 2>&1)"; code=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  info "exit code: $code"

  if (( code == 0 )); then
    fail "LEAST PRIVILEGE IS BROKEN — the terraform token READ the private deploy key."
    fail "Check: vault policy read tf-policy   (secret/data/ssh/deploy must be absent)"
  elif printf '%s' "$out" | grep 'permission denied' >/dev/null; then
    pass "denied with 403 permission denied — splitting the keypair holds"
    info "the same denial through Terraform:  terraform -chdir=terraform/deny-demo plan"
  else
    fail "command failed, but not with 'permission denied'. Read the error above; that is a connectivity or path problem, not a policy proof."
  fi
  printf '\n'

  check_state

  # ── corroboration ───────────────────────────────────────────────
  hr; printf '  Capabilities, from each token'"'"'s own point of view\n'; hr
  printf '    tf  -> %-32s : %s\n' "$VAULT_DB_CREDS_PATH" \
    "$(VAULT_TOKEN="$TF_TOKEN"  vault token capabilities "$VAULT_DB_CREDS_PATH"     2>/dev/null || echo '?')"
  printf '    tf  -> %-32s : %s\n' "secret/data/ssh/deploy-pub" \
    "$(VAULT_TOKEN="$TF_TOKEN"  vault token capabilities secret/data/ssh/deploy-pub 2>/dev/null || echo '?')"
  printf '    tf  -> %-32s : %s\n' "secret/data/ssh/deploy" \
    "$(VAULT_TOKEN="$TF_TOKEN"  vault token capabilities secret/data/ssh/deploy     2>/dev/null || echo '?')"
  printf '    ans -> %-32s : %s\n' "secret/data/ssh/deploy-pub" \
    "$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities secret/data/ssh/deploy-pub 2>/dev/null || echo '?')"
  printf '    ans -> %-32s : %s\n' "$VAULT_DB_CREDS_PATH" \
    "$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities "$VAULT_DB_CREDS_PATH"     2>/dev/null || echo '?')"
  printf '\n'

  # ── the lease lifecycle, as your SOC would see it ───────────────
  hr; printf '  Audit trail — dynamic credential issued, then revoked\n'; hr
  compose exec -T vault sh -c 'tail -n 400 /vault/logs/audit.log' 2>/dev/null \
    | jq -c 'select(.type=="response" and (.request.path|test("^database/creds/|^sys/leases/revoke")))
             | {time, path: .request.path, policies: .auth.policies,
                lease: (.response.secret.lease_id // .response.lease_id // .response.data.lease_id // null),
                ttl:   (.response.secret.lease_duration // .response.lease_duration // null)}' 2>/dev/null \
    | tail -n 4 | sed 's/^/    /' \
    || warn "could not read the audit log — is the file audit device enabled?"
  printf '\n'
  info "the credential Terraform used never appears in this log, only its lease."
  info "Values are HMAC-SHA256'd with a per-cluster salt; the metadata is the point."
  printf '\n'

  hr; printf '  PostgreSQL log — a second, independent witness\n'; hr
  compose logs --tail=200 postgres 2>/dev/null \
    | grep -E 'connection (authorized|authenticated).*v-approle' | tail -n 3 | sed 's/^/    /' \
    || true
  info "empty until a terraform apply has run — Vault and Terraform cannot forge this."
  printf '\n'

  if (( RC == 0 )); then
    banner "PHASE 2 VERIFIED — dynamic credential leased and revoked, private key still denied"
  else
    banner "PHASE 2 FAILED — see FAIL lines above"
  fi
  return $RC
}

main "$@"
