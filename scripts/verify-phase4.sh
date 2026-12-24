#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/verify-phase4.sh
#
# PHASE 4.1. Three checks. CHECK 3 MUST FAIL — that failure is the
# deliverable.
#
#   CHECK 1  secret/ansible/become has been rotated, and the target took it
#   CHECK 2  the proof of that is FRESH — the stamp describes THIS container
#   CHECK 3  the CONSUMER cannot rewrite its own credential          -> 403
#
# Exit 0 only if all three behave as specified.
# Requires: source ~/.vault-lab/env.sh
#
# ── HOW 4.2 AND 4.3 EXTEND THIS FILE ──────────────────────────────
# Check numbers are assigned at RUN TIME by check_header, in the order
# the CHECKS array lists them. A later phase appends its function above
# the APPEND POINT marker near the bottom and adds its name to the end of
# that array. Nothing renumbers, nothing is rewritten, and CHECK 3 stays
# CHECK 3 — which matters, because docs/phase4-rotation.md and the
# internship report both cite it by number.
# ══════════════════════════════════════════════════════════════════
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

RC=0
CHECK_N=0

pass() { printf '%s  PASS%s  %s\n' "$C_OK"  "$C_RESET" "$*"; }
fail() { printf '%s  FAIL%s  %s\n' "$C_ERR" "$C_RESET" "$*"; RC=1; }
info() { printf '    %s\n' "$*"; }

# Numbers are assigned here, at run time, so appending a check never
# renumbers an existing one.
check_header() {
  CHECK_N=$(( CHECK_N + 1 ))
  hr; printf '  CHECK %d — %s\n' "$CHECK_N" "$*"; hr
}

ANS_TOKEN=""
cleanup() {
  [[ -n "$ANS_TOKEN" ]] && VAULT_TOKEN="$ANS_TOKEN" vault token revoke -self >/dev/null 2>&1
  return 0
}
trap cleanup EXIT

usage() {
  cat <<'USAGE'
verify-phase4.sh — the become-password rotation, proven.

  ./scripts/verify-phase4.sh
  ./scripts/verify-phase4.sh --help

Requires an authenticated session:  source ~/.vault-lab/env.sh
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    *)         die "unknown argument: $1  (try --help)" ;;
  esac
done

# Same shape as verify-phase1/2/3.sh, for the same reason: a check that
# uses the OPERATOR token proves what the operator can do, not what the
# machine identity can do. Every denial in this repo is measured from the
# denied identity's own point of view.
login_as() {
  local role="$1" role_id secret_id
  role_id="$(vault read -field=role_id "auth/approle/role/${role}/role-id")"           || return 1
  secret_id="$(vault write -f -field=secret_id "auth/approle/role/${role}/secret-id")" || return 1
  vault write -field=token auth/approle/login role_id="$role_id" secret_id="$secret_id"
}

# ── CHECK 1 ───────────────────────────────────────────────────────
check_rotation_landed() {
  check_header "the become password has been rotated, and the target took it"

  local v vhash shadow
  v="$(kv_version "$VAULT_BECOME_PATH")"
  if [[ -z "$v" ]]; then
    fail "cannot read the version of $VAULT_BECOME_PATH — ./scripts/configure-phase3.sh"
    printf '\n'; return
  fi
  info "secret/ansible/become version : $v"

  if (( v >= 2 )); then
    pass "the secret has been rotated at least once (v${v})"
  else
    fail "still at version 1 — nothing has ever been rotated"
    info "rotate:  ./scripts/rotate-and-verify.sh"
  fi

  # The state of the previous version, named rather than assumed. Three
  # possible answers and they mean different things: false = a fallback
  # exists and the window is OPEN; true = it was destroyed on purpose;
  # absent = it is not in the history at all.
  local prev destroyed
  prev=$(( v - 1 ))
  if (( prev >= 1 )); then
    destroyed="$(kv_version_destroyed "$VAULT_BECOME_PATH" "$prev")"
    case "$destroyed" in
      false)  info "previous version v${prev}   : readable — the rotation window is OPEN" ;;
      true)   info "previous version v${prev}   : destroyed — the window is CLOSED" ;;
      absent) info "previous version v${prev}   : not in the history" ;;
      *)      info "previous version v${prev}   : ${destroyed}" ;;
    esac
  fi

  if ! ssh_target_running; then
    fail "container $SSH_TARGET_CONTAINER is not running — CHECK 1 cannot be completed"
    info "Terraform owns it:  make tf-plan && make tf-apply"
    printf '\n'; return
  fi

  # Digests, not values. The comparison is exact; the display is not the
  # credential. threat-model row 34.
  vhash="$(vault kv get -field=password_hash "$VAULT_BECOME_PATH" 2>/dev/null | tr -d '\n')"
  shadow="$(target_shadow_field)"
  info "vault password_hash sha256[0:16] : $(printf '%s' "$vhash"  | digest16)"
  info "target /etc/shadow  sha256[0:16] : $(printf '%s' "$shadow" | digest16)"

  if [[ -z "$shadow" ]]; then
    fail "no shadow entry for '${SSH_TARGET_USER}' on the target"
    info "look:  docker exec $SSH_TARGET_CONTAINER getent passwd"
  elif [[ -n "$vhash" && "$vhash" == "$shadow" ]]; then
    pass "the host holds exactly the hash Vault holds — the rotation reached the consumer"
    info "nothing in this repo carries either value. The play read it at run time."
  else
    fail "the host is NOT on the current version"
    info "most likely the container has started since the last play: the image's init"
    info "script resets the deploy password to a random value nobody holds."
    info "fix:  source ./scripts/ansible-approle-env.sh && make ansible-run"
  fi
  vhash=""; shadow=""
  printf '\n'
}

# ── CHECK 2 ───────────────────────────────────────────────────────
check_proof_is_fresh() {
  check_header "the proof is FRESH — the stamp describes THIS container"

  if ! ssh_target_running; then
    fail "container $SSH_TARGET_CONTAINER is not running — CHECK 2 cannot be completed"
    printf '\n'; return
  fi

  info "/etc/vault-lab-phase3.stamp is written as root by PLAY 2, and CHECK 4 of"
  info "verify-phase3.sh treats its existence as proof that a privileged write"
  info "happened. /etc lives in the container layer and survives a start, so the"
  info "stamp outlives the state it describes. An artefact proving something"
  info "happened ONCE is not proof that it is still true — so bound it by time."
  printf '\n'

  local stamped started s b
  stamped="$(target_stamp_configured_at)"
  started="$(target_started_at)"
  info "stamp configured_at : ${stamped:-<absent>}"
  info "container StartedAt : ${started:-<unknown>}"
  printf '\n'
  info "StartedAt, not RestartCount. A daemon-level restart — Docker Desktop or"
  info "WSL coming back, with restart=unless-stopped bringing the container up —"
  info "leaves RestartCount at 0 while StartedAt moves. Checking RestartCount"
  info "would report no drift through exactly the event that caused the drift."

  if [[ -z "$stamped" ]]; then
    fail "$PHASE3_STAMP has no configured_at — PLAY 2 has never completed on this container"
    info "fix:  source ./scripts/ansible-approle-env.sh && make ansible-run"
    printf '\n'; return
  fi

  s="$(date -d "$stamped" +%s 2>/dev/null || echo '')"
  b="$(date -d "$started" +%s 2>/dev/null || echo '')"
  if [[ -z "$s" || -z "$b" ]]; then
    fail "could not parse one of those timestamps — freshness unproven"
  elif (( s >= b )); then
    pass "the stamp was written AFTER this container started — it describes the live state"
  else
    fail "the stamp predates this container's current start: it is STALE"
    info "everything it asserts was undone $(( (b - s) / 60 )) minute(s) after it was written:"
    info "the init script re-appended NOPASSWD and reset the deploy password."
    info "fix:  source ./scripts/ansible-approle-env.sh && make ansible-run"
  fi
  printf '\n'
}

# ── CHECK 3 — MUST FAIL ───────────────────────────────────────────
check_consumer_cannot_write() {
  check_header "the CONSUMER rewrites its own credential  (MUST FAIL)"

  info "ansible-policy grants read on $VAULT_BECOME_DATA_PATH and nothing else."
  info "Phase 3 proved that TERRAFORM cannot read it. This proves that ANSIBLE"
  info "cannot write it: a compromised playbook run cannot set a password it chose"
  info "itself, and cannot lock the operator out of every host it reaches."
  info "Provisioning a credential and consuming one are different privileges, and"
  info "after a rotation that distinction is exactly what still has to hold."
  printf '\n'

  # Ask the policy engine BEFORE attempting the write. `vault token
  # capabilities` is a read against sys/capabilities-self and changes
  # nothing. If the answer is not exactly "read", the write might SUCCEED
  # — and a successful write here installs a password nobody holds. A
  # must-fail test that can damage the lab when it does not fail is a bad
  # test, so the destructive form only runs once the safe form agrees.
  local caps
  caps="$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities "$VAULT_BECOME_DATA_PATH" 2>/dev/null || echo '?')"
  info "ansible token capabilities on $VAULT_BECOME_DATA_PATH : $caps"

  if [[ "$caps" != "read" ]]; then
    fail "expected exactly 'read'. NOT attempting the write — it might succeed."
    info "fix vault/ansible-policy.hcl, then re-apply it:  ./scripts/configure-phase3.sh"
    printf '\n'; return
  fi

  local out code
  out="$(VAULT_TOKEN="$ANS_TOKEN" vault kv put "$VAULT_BECOME_PATH" \
           password=THIS-WRITE-MUST-BE-DENIED 2>&1)"; code=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  info "exit code: $code"

  if (( code == 0 )); then
    fail "LEAST PRIVILEGE IS BROKEN — the ansible token WROTE the become path."
    fail "It has just installed a password nobody holds. Recover NOW:"
    info "    ./scripts/configure-phase3.sh --rotate"
    info "    docker restart $SSH_TARGET_CONTAINER && sleep 5"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
  elif printf '%s' "$out" | grep 'permission denied' >/dev/null; then
    pass "denied with 403 permission denied — read is enough to USE a credential;"
    info "write would be enough to OWN the host. The policy grants only the first."
    info "the same denial in the other direction:  make ansible-deny"
  else
    fail "the write failed, but NOT with 'permission denied'. Read the error above:"
    info "that is a connectivity or path problem, not a policy proof."
  fi
  printf '\n'
}

# ── corroboration ─────────────────────────────────────────────────
show_capabilities() {
  hr; printf '  Capabilities, from the consumer'"'"'s own point of view\n'; hr
  printf '    ans -> %-34s : %s\n' "$VAULT_BECOME_DATA_PATH" \
    "$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities "$VAULT_BECOME_DATA_PATH" 2>/dev/null || echo '?')"
  printf '    ans -> %-34s : %s\n' "secret/metadata/${VAULT_BECOME_KV}" \
    "$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities "secret/metadata/${VAULT_BECOME_KV}" 2>/dev/null || echo '?')"
  printf '    ans -> %-34s : %s\n' "secret/destroy/${VAULT_BECOME_KV}" \
    "$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities "secret/destroy/${VAULT_BECOME_KV}" 2>/dev/null || echo '?')"
  printf '\n'
  info "read on the data path, read on the metadata path so a consumer can SEE that"
  info "a rotation happened without being handed the credential, and deny on destroy:"
  info "closing a rotation window is the operator's decision, not the consumer's."
  printf '\n'
}

show_audit() {
  hr; printf '  Audit trail — the rotation itself\n'; hr
  audit_tail 4000 \
    | jq -c 'select(.type=="response"
                    and .request.path=="secret/data/ansible/become"
                    and (.request.operation=="create" or .request.operation=="update")
                    and ((.error // "") == ""))
             | {time, op: .request.operation, policies: .auth.policies}' 2>/dev/null \
    | tail -n 4 | sed 's/^/    /' \
    || warn "could not read the audit log"
  printf '\n'
  info "one line per SUCCESSFUL rotation, and the policies field says WHO. The"
  info "operator writes this path; ansible-policy never appears on a create or"
  info "an update that went through."
  info ""
  info "A DENIED write is excluded here on purpose and shows up in the next"
  info "block instead. Read the two as a pair: this one answers what HAPPENED,"
  info "that one answers what was ATTEMPTED. A query that mixes them reports a"
  info "refused write as a rotation, which is how you end up believing a"
  info "credential changed when it did not."
  printf '\n'

  hr; printf '  Audit trail — the denial CHECK 3 just produced\n'; hr
  audit_tail 400 \
    | jq -c 'select(.type=="response" and .error != null and (.request.path|test("ansible/become")))
             | {time, path: .request.path, op: .request.operation, policies: .auth.policies, error}' 2>/dev/null \
    | tail -n 1 | sed 's/^/    /' \
    || warn "could not read the audit log"
  printf '\n'
  info "that JSON line is your SIEM rule. Values are HMAC-SHA256 with a per-cluster"
  info "salt, so this log proves ACCESS and never CONTENT — it can tell you the"
  info "become path was written at that instant by a token carrying those policies,"
  info "and it cannot tell you one character of what was written."
  printf '\n'
}

# ══════════════════════════════════════════════════════════════════
# the check list
#
# APPEND POINT FOR 4.2 AND 4.3
# Add new check functions ABOVE this comment, then append their names to
# the END of the array below. Do not reorder and do not renumber: CHECK 3
# is cited by number in docs/phase4-rotation.md and in the report.
CHECKS=(
  check_rotation_landed
  check_proof_is_fresh
  check_consumer_cannot_write
)
# END APPEND POINT
# ══════════════════════════════════════════════════════════════════

main() {
  require_cmd vault jq docker
  require_token
  require_docker

  banner "Phase 4 — verification"

  if ! seal_status_json >/dev/null 2>&1; then
    warn "no Vault API at $VAULT_ADDR — the container is not running."
    die  "start it:  ./scripts/bootstrap.sh --auto-unseal"
  fi
  if vault_sealed; then
    warn "Vault is SEALED. The file backend keeps the encrypted data, never the master key."
    die  "unseal it:  ./scripts/bootstrap.sh --auto-unseal  &&  source $ENV_FILE"
  fi

  become_secret_exists \
    || die "$VAULT_BECOME_PATH does not exist. Run: ./scripts/configure-phase3.sh"

  log "Minting a single-use SecretID and a 60m token for the ansible role"
  ANS_TOKEN="$(login_as ansible)" || die "ansible AppRole login failed"
  ok "ansible token $(fp "$ANS_TOKEN")"
  printf '\n'

  local c
  for c in "${CHECKS[@]}"; do
    "$c"
  done

  show_capabilities
  show_audit

  if (( RC == 0 )); then
    banner "PHASE 4.1 VERIFIED — rotated, delivered, fresh, and the consumer still cannot write"
  else
    banner "PHASE 4.1 FAILED — see FAIL lines above"
  fi
  return $RC
}

main "$@"
