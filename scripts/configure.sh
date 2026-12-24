#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/configure.sh
#
# Everything after bootstrap:
#   1. audit device      enabled BEFORE the first secret is written
#   2. KV v2             mounted at secret/
#   3. secrets           secret/db/creds, secret/ssh/deploy
#   4. policies          tf-policy, ansible-policy
#   5. AppRole           roles "terraform" and "ansible", 60m token TTL
#
# Idempotent: existing secrets are NOT overwritten unless --rotate is passed.
#
# Requires: source ~/.vault-lab/env.sh
# ══════════════════════════════════════════════════════════════════
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

ROTATE=0

# Anything registered here is removed on exit, however we exit — except the
# staging SSH key when KEEP_STAGING_KEY is set, because in that case Vault's
# copy is unusable and the local one is all you have left.
CLEANUP_FILES=()
KEEP_STAGING_KEY=0
cleanup() {
  local f targets=()
  (( ${#CLEANUP_FILES[@]} )) || return 0
  for f in "${CLEANUP_FILES[@]}"; do
    (( KEEP_STAGING_KEY )) && [[ "$f" == *staging_deploy_key* ]] && continue
    targets+=("$f")
  done
  (( ${#targets[@]} )) || return 0
  shred -u "${targets[@]}" 2>/dev/null || rm -f "${targets[@]}" 2>/dev/null || true
}
trap cleanup EXIT

usage() {
  cat <<'USAGE'
configure.sh — KV v2, secrets, policies and AppRole.

  ./scripts/configure.sh            create anything missing, never overwrite
  ./scripts/configure.sh --rotate   write a NEW version of both secrets
  ./scripts/configure.sh --help

Requires an authenticated session:  source ~/.vault-lab/env.sh
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rotate)  ROTATE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)         die "unknown argument: $1  (try --help)" ;;
  esac
done

# ── 1. audit ──────────────────────────────────────────────────────
step_audit() {
  # THREE states, not two. `vault audit list` reads sys/audit, which is a
  # SUDO-protected path, and the Phase 4.3 operator identity deliberately
  # has no sudo anywhere - see the DELIBERATELY ABSENT block in
  # vault/operator-policy.hcl. So "cannot list" is a normal answer for the
  # identity this script now runs as, and it is not the same answer as
  # "not enabled".
  local out code
  if out="$(vault audit list -format=json 2>&1)"; then code=0; else code=$?; fi

  # STATE 1 - listed, and the file device is there. The root path.
  if (( code == 0 )) && printf '%s' "$out" | jq -e '."file/"' >/dev/null 2>&1; then
    skip "audit device file/ already enabled"
    return
  fi

  # STATE 2 - listed, and it is NOT there. Enable it. Still the root path:
  # sys/audit/file needs sudo to write, so this only ever succeeds with a
  # root token, which is exactly when it should run - once, at bootstrap,
  # BEFORE the first secret is written.
  if (( code == 0 )); then
    vault audit enable file file_path=/vault/logs/audit.log >/dev/null
    ok "audit device enabled -> /vault/logs/audit.log"
    log "    values are HMAC-SHA256'd with a per-cluster salt, not plaintext -"
    log "    but the log still maps principal -> secret -> timestamp. Treat as sensitive."
    warn "if EVERY audit device fails to write, Vault stops serving requests rather than lose the trail."
    return
  fi

  # STATE 3 - the listing itself was REFUSED.
  if ! printf '%s' "$out" | grep -F 'permission denied' >/dev/null; then
    printf '%s\n' "$out" | sed 's/^/    /' >&2
    die "vault audit list failed, and not with 'permission denied'. Read the error above: that is connectivity, not policy."
  fi

  skip "cannot LIST audit devices - this token has no sudo on sys/audit"
  log "    That is the Phase 4.3 design, not a fault. Enabling an audit device is"
  log "    a one-time ROOT action, and sudo on sys/audit would also carry"
  log "    'delete sys/audit/file' - the capability to turn the trail off."
  log "    Measured on this build:  ./scripts/configure-operator.sh --probe-audit"

  # So ask the better question instead: is it WRITING? A device can be
  # enabled and failing, and `vault audit list` says yes to both.
  local rc=0
  audit_device_live || rc=$?
  case "$rc" in
    0) ok "audit device is LIVE - a request made just now appeared in /vault/logs/audit.log"
       log "    that is stronger than 'vault audit list' would have told you: it proves"
       log "    the device is writing, not merely mounted." ;;
    2) warn "could not make the probe request - no token, sealed Vault, or no API."
       warn "The audit device was NOT verified. Fix the session and re-run:"
       die  "    source ./scripts/operator-env.sh   &&   ./scripts/configure.sh" ;;
    *) warn "NO new entry appeared in /vault/logs/audit.log after a request that"
       warn "definitely reached Vault. Either the device is disabled, or it is"
       warn "enabled and failing, or the vault container is unreachable from here."
       warn "Nothing this lab writes from now on would be recorded. Check, with root:"
       warn "    vault audit list"
       warn "    make logs"
       die  "refusing to configure secrets with no working audit trail" ;;
  esac
}

# ── 2. KV v2 ──────────────────────────────────────────────────────
step_kv() {
  if vault secrets list -format=json | jq -e '."secret/".options.version == "2"' >/dev/null 2>&1; then
    skip "KV v2 already mounted at secret/"
    return
  fi
  vault secrets enable -path=secret -version=2 kv >/dev/null
  ok "KV v2 mounted at secret/  (versioning is what makes Phase 4 rollback safe)"
}

# ── 3. secrets ────────────────────────────────────────────────────
secret_exists() { vault kv get -format=json "$1" >/dev/null 2>&1; }
secret_version() { vault kv metadata get -format=json "$1" | jq -r '.data.current_version'; }

write_db_creds() {
  # The password is generated, piped and stored without ever existing as a
  # file, a shell variable, or an argv element. `=-` reads that value from
  # stdin; `tr -d` strips the newline that would otherwise become part of it.
  openssl rand -base64 32 | tr -d '\n' \
    | vault kv put secret/db/creds username=app_rw password=- >/dev/null
  ok "secret/db/creds -> version $(secret_version secret/db/creds)"
}

# Fingerprint of the private_key currently stored in Vault, or empty if it is
# absent, unreadable, or does not parse as an SSH key.
stored_ssh_fingerprint() {
  local rt="$VAULT_LAB_HOME/.roundtrip.$$" fpr=""
  CLEANUP_FILES+=("$rt")
  if ( umask 077; vault kv get -field=private_key secret/ssh/deploy > "$rt" 2>/dev/null ) \
     && [[ -s "$rt" ]]; then
    fpr="$(ssh-keygen -lf "$rt" 2>/dev/null | awk '{print $2}')" || fpr=""
  fi
  rm -f "$rt"
  printf '%s' "$fpr"
}

write_ssh_deploy() {
  local keyfile="$VAULT_LAB_HOME/staging_deploy_key"
  CLEANUP_FILES+=("$keyfile" "$keyfile.pub")

  rm -f "$keyfile" "$keyfile.pub"
  ssh-keygen -t ed25519 -N '' -C 'deploy@vault-iac-lab' -f "$keyfile" -q

  vault kv put secret/ssh/deploy \
      private_key=@"$keyfile" \
      public_key=@"$keyfile.pub" >/dev/null

  # Prove the key round-tripped byte-intact BEFORE destroying the local copy.
  # `@file` reads raw bytes; a lost trailing newline yields a PEM that looks
  # correct in the UI and fails at ssh time.
  local local_fp vault_fp
  local_fp="$(ssh-keygen -lf "$keyfile" | awk '{print $2}')"
  vault_fp="$(stored_ssh_fingerprint)"

  if [[ -z "$vault_fp" ]]; then
    KEEP_STAGING_KEY=1
    warn "the value stored at secret/ssh/deploy does not parse as an SSH key."
    warn "Almost always a trailing-newline problem in the @file read."
    warn "Your local copy is KEPT at $keyfile — do not delete it. Compare with:"
    warn "    vault kv get -field=private_key secret/ssh/deploy | diff - $keyfile"
    die  "aborting before destroying the only good copy of the key"
  fi

  if [[ "$local_fp" != "$vault_fp" ]]; then
    KEEP_STAGING_KEY=1
    warn "fingerprint mismatch  local=$local_fp  vault=$vault_fp"
    warn "Your local copy is KEPT at $keyfile"
    die  "aborting before destroying the only good copy of the key"
  fi

  shred -u "$keyfile" "$keyfile.pub" 2>/dev/null || rm -f "$keyfile" "$keyfile.pub"
  ok "secret/ssh/deploy -> version $(secret_version secret/ssh/deploy)"
  ok "    fingerprint verified: $vault_fp — local copy destroyed, Vault is now sole custodian"
}

step_secrets() {
  if secret_exists secret/db/creds && (( ! ROTATE )); then
    skip "secret/db/creds exists at version $(secret_version secret/db/creds)  (--rotate to add a version)"
  else
    write_db_creds
  fi

  if secret_exists secret/ssh/deploy && (( ! ROTATE )); then
    # Re-verify on every run. A key that was stored corrupt must not be
    # silently accepted just because something exists at the path.
    local fp_now
    fp_now="$(stored_ssh_fingerprint)"
    if [[ -z "$fp_now" ]]; then
      die "secret/ssh/deploy exists but does not parse as an SSH key. Rewrite it:  ./scripts/configure.sh --rotate"
    fi
    skip "secret/ssh/deploy exists at version $(secret_version secret/ssh/deploy), fingerprint $fp_now"
  else
    write_ssh_deploy
  fi
}

# ── 4. policies ───────────────────────────────────────────────────
step_policies() {
  local p f
  for p in tf-policy ansible-policy; do
    f="$REPO_ROOT/vault/${p}.hcl"
    [[ -f "$f" ]] || die "missing policy file: $f"
    vault policy write "$p" "$f" >/dev/null
    ok "policy applied: $p  ($(grep -c '^path ' "$f") paths)"
  done
}

# ── 5. AppRole ────────────────────────────────────────────────────
step_approle() {
  if vault auth list -format=json | jq -e '."approle/"' >/dev/null 2>&1; then
    skip "approle auth method already enabled"
  else
    vault auth enable approle >/dev/null
    ok "approle auth method enabled"
  fi

  configure_role terraform tf-policy
  configure_role ansible   ansible-policy
}

configure_role() {
  local role="$1" policy="$2" role_id

  vault write "auth/approle/role/${role}" \
      token_policies="${policy}" \
      token_ttl="60m" \
      token_max_ttl="60m" \
      token_type="service" \
      token_num_uses=0 \
      bind_secret_id=true \
      secret_id_ttl="10m" \
      secret_id_num_uses=1 >/dev/null

  # RoleID is a stable, low-sensitivity identifier — safe to stage on disk and
  # bake into config. The SecretID is the actual credential and is NEVER
  # written here; it is minted just-in-time and response-wrapped.
  role_id="$(vault read -field=role_id "auth/approle/role/${role}/role-id")"
  printf '%s' "$role_id" > "$APPROLE_DIR/${role}.role_id"
  chmod 600 "$APPROLE_DIR/${role}.role_id"

  ok "role '${role}' -> [${policy}]  ttl=60m  role_id=$(fp "$role_id")  staged at ~/.vault-lab/approle/${role}.role_id"
}

main() {
  banner "Phase 1 — configure"
  require_cmd vault jq curl openssl ssh-keygen
  require_token
  lab_home_init

  step_audit
  step_kv
  step_secrets
  step_policies
  step_approle

  printf '\n'
  banner "Configured"
  printf '  Mint a response-wrapped SecretID (never cached on disk):\n\n'
  # These lines print literal shell for the operator to copy. Not expansion.
  # shellcheck disable=SC2016
  printf '    WRAP=$(vault write -f -wrap-ttl=120s -field=wrapping_token \\\n'
  printf '             auth/approle/role/terraform/secret-id)\n'
  # shellcheck disable=SC2016
  printf '    VAULT_TOKEN="$WRAP" vault unwrap -field=secret_id\n\n'
  printf '  Then:  ./scripts/verify-phase1.sh\n\n'
}

main "$@"
