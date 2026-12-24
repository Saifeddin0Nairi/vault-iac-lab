#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/verify-phase4.sh
#
# PHASE 4.1 + 4.2 + 4.3. Eight checks. CHECK 3 and CHECK 6 MUST FAIL - that
# failure is the deliverable. CHECK 8 MUST FAIL until root is revoked - that
# failure is the forcing function.
# deliverable.
#
#   CHECK 1  secret/ansible/become has been rotated, and the target took it
#   CHECK 2  the proof of that is FRESH — the stamp describes THIS container
#   CHECK 3  the CONSUMER cannot rewrite its own credential          -> 403
#   CHECK 4  the keypair rotated and is still ONE source of truth
#   CHECK 5  the rotation window: open, closed, and safe to close?
#   CHECK 6  TERRAFORM cannot read the ROTATED private key           -> 403
#   CHECK 7  the operator identity is SCOPED, and it is not root
#   CHECK 8  the bootstrap root token is DEAD                     -> forcing function
#
# Exit 0 only if all eight behave as specified.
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
verify-phase4.sh - the rotation and the operator identity, proven.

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
  # A tail is a WINDOW, not a history. This caption used to end at
  # "one line per SUCCESSFUL rotation" and that quietly became false as
  # the log grew - the create of v1 scrolled past 4000 entries somewhere
  # between 2026-08-24 and 2026-08-25, and the block went from three
  # lines to two with nothing to say it had. Name the bound.
  local _rot_ver _rot_scanned
  _rot_ver="$(kv_version "$VAULT_BECOME_PATH")"
  _rot_scanned="$(audit_tail 4000 | wc -l | tr -d " ")"
  info "one line per successful rotation THAT IS STILL IN THIS WINDOW, and the"
  info "policies field says WHO. The operator writes this path; ansible-policy"
  info "never appears on a create or an update that went through."
  info ""
  info "KV metadata says the current version is ${_rot_ver:-?}. Count the lines above:"
  info "fewer than ${_rot_ver:-N} means the WINDOW is the limit and not the history."
  info "audit_tail read the last ${_rot_scanned} entries, and a busy lab pushes older"
  info "ones past that. A rotation count taken from a tail is a LOWER BOUND and it"
  info "shrinks as the log grows - the wrong direction to be wrong in. The authority"
  info "on how many versions exist is:  vault kv metadata get $VAULT_BECOME_PATH"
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

# ==================================================================
# PHASE 4.2 - CHECKS 4, 5 and 6
#
# Appended through the contract 4.1 wrote into this file: functions go
# ABOVE the APPEND POINT marker, names go on the END of the CHECKS array,
# numbers are assigned at run time by check_header. CHECK 3 is still
# CHECK 3, which is what docs/phase4-rotation.md and the report cite.
# ==================================================================

# ── CHECK 4 ───────────────────────────────────────────────────────
# Everything read here is a PUBLIC key or a version number. The private
# half is never fetched by this script at all - it is proven separately,
# by the SSH login in verify-phase3.sh CHECK 5, which is the only proof
# that does not require handling it.
check_keypair_is_one_source_of_truth() {
  check_header "the keypair rotated, and it is still ONE source of truth"

  if ! command -v ssh-keygen >/dev/null 2>&1; then
    fail "ssh-keygen is not installed - CHECK 4 cannot fingerprint anything"
    info "install it:  sudo apt-get install -y openssh-client"
    printf '\n'; return
  fi

  local vp vpub fp_priv fp_pub fp_host fp_stamp auth
  vp="$(kv_version "$VAULT_SSH_PRIV_PATH")"
  vpub="$(kv_version "$VAULT_SSH_PUB_PATH")"
  info "$(printf '%-40s %s' "$VAULT_SSH_PRIV_PATH version" "${vp:-<unreadable>}")"
  info "$(printf '%-40s %s' "$VAULT_SSH_PUB_PATH version" "${vpub:-<unreadable>}")"

  if [[ -z "$vp" ]]; then
    fail "cannot read the version of $VAULT_SSH_PRIV_PATH"
    printf '\n'; return
  fi
  if (( vp >= 2 )); then
    pass "the keypair has been rotated at least once (v${vp})"
  else
    fail "still at version 1 - the keypair has never been rotated"
    info "this is Phase 4.2's deliverable. Read the runbook FIRST - it replaces"
    info "the target container - then:"
    info "    make rotate-keys-plan     the plan, changing nothing"
    info "    make rotate-keys          the rotation"
  fi

  # Read as the ANSIBLE AppRole, not as the operator. A positive read
  # proven with a root token proves what root can do.
  fp_priv="$(VAULT_TOKEN="$ANS_TOKEN" vault kv get -field=public_key "$VAULT_SSH_PRIV_PATH" 2>/dev/null | ssh_fingerprint_of)"
  fp_pub="$(VAULT_TOKEN="$ANS_TOKEN" vault kv get -field=public_key "$VAULT_SSH_PUB_PATH" 2>/dev/null | ssh_fingerprint_of)"
  fp_host="$(target_public_key_env | ssh_fingerprint_of)"
  fp_stamp="$(target_stamp_field deploy_public_key | ssh_fingerprint_of)"

  printf '\n'
  info "$(printf '%-40s %s' "$VAULT_SSH_PRIV_PATH  public half" "${fp_priv:-<unreadable>}")"
  info "$(printf '%-40s %s' "$VAULT_SSH_PUB_PATH" "${fp_pub:-<unreadable>}")"
  info "$(printf '%-40s %s' "container PUBLIC_KEY (docker inspect)" "${fp_host:-<unreadable>}")"
  info "$(printf '%-40s %s' "stamp deploy_public_key" "${fp_stamp:-<absent>}")"
  printf '\n'

  if [[ -n "$fp_priv" && "$fp_priv" == "$fp_pub" ]]; then
    pass "the two Vault paths hold the same key - ONE source of truth survived the rotation"
    info "Terraform may read only the public path; Ansible reads both. Splitting the"
    info "keypair costs nothing until a rotation, and then it is what lets one write"
    info "reach both consumers."
  else
    fail "the two Vault paths DISAGREE - the keypair has drifted"
    info "repair:  ./scripts/configure-phase2.sh"
  fi

  if ! ssh_target_running; then
    fail "container $SSH_TARGET_CONTAINER is not running - the host half of CHECK 4 cannot be completed"
    info "Terraform owns it:  make tf-plan && make tf-apply && make tf-clean-leases"
    printf '\n'; return
  fi

  if [[ -n "$fp_host" && "$fp_host" == "$fp_pub" ]]; then
    pass "the running container holds that key - the push ARRIVED"
    info "read back out of docker inspect, not out of terraform apply's exit code."
    info "An apply that exits 0 says Terraform is satisfied; this says the host is."
  else
    fail "the container is NOT on the current public key"
    info "  container : ${fp_host:-<unreadable>}"
    info "  vault     : ${fp_pub:-<unreadable>}"
    info "fix:  make tf-plan && make tf-apply && make tf-clean-leases"
    info "then, because the container will have been REPLACED:"
    info "    ssh-keygen -R '[$SSH_TARGET_ADDR]:$SSH_TARGET_PORT' -f $LAB_KNOWN_HOSTS"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
  fi

  if [[ -n "$fp_stamp" && "$fp_stamp" == "$fp_pub" ]]; then
    pass "the stamp PLAY 2 wrote names this same key - the play ran AFTER the rotation"
  else
    fail "the stamp names ${fp_stamp:-<absent>}, not ${fp_pub:-<unknown>}"
    info "PLAY 2 has not run since the key changed:"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
  fi

  # What sshd will actually accept. The path is a property of the image,
  # so a miss is reported and never failed.
  auth="$(target_authorized_keys)"
  if [[ -z "$auth" ]]; then
    info "authorized_keys: not at /config/.ssh or /home/$SSH_TARGET_USER/.ssh on this image"
    info "  (informational. The SSH login in verify-phase3.sh CHECK 5 is the real proof.)"
  elif printf '%s\n' "$auth" | ssh_fingerprint_of | grep -F "${fp_pub:-__none__}" >/dev/null; then
    pass "the key sshd will accept fingerprints to the key Vault holds"
  else
    info "authorized_keys does not fingerprint to ${fp_pub:-<unknown>} - look:"
    info "    docker exec $SSH_TARGET_CONTAINER cat /config/.ssh/authorized_keys"
  fi
  printf '\n'
}

# ── CHECK 5 ───────────────────────────────────────────────────────
# The window's state, and whether it can be closed - measured, not
# assumed. CHECK 1 already fails if THIS host is behind; CHECK 5 answers
# a different question: is it safe to destroy version N-1 for good?
check_rotation_window_state() {
  check_header "the rotation window: open, closed, and whether it may be closed"

  local v prev state vhash vd hosts host shadow sd
  local total=0 on_n=0 behind=0 unknown=0

  v="$(kv_version "$VAULT_BECOME_PATH")"
  if [[ -z "$v" ]]; then
    fail "cannot read the version of $VAULT_BECOME_PATH"
    printf '\n'; return
  fi
  info "current version : v$v"

  if (( v < 2 )); then
    pass "only one version has ever existed - there is no window to close"
    printf '\n'; return
  fi

  prev=$(( v - 1 ))
  state="$(kv_version_destroyed "$VAULT_BECOME_PATH" "$prev")"
  case "$state" in
    false)  info "version v$prev  : READABLE - the window is OPEN" ;;
    true)   info "version v$prev  : destroyed - the window is CLOSED" ;;
    absent) info "version v$prev  : not in the history" ;;
    *)      info "version v$prev  : $state" ;;
  esac
  printf '\n'

  vhash="$(vault kv get -field=password_hash "$VAULT_BECOME_PATH" 2>/dev/null | tr -d '\n')"
  vd="$(printf '%s' "$vhash" | digest16)"
  vhash=""
  info "vault password_hash sha256[0:16] : $vd"
  printf '\n'

  # Every host that holds a COPY of this password, from the inventory.
  # An empty answer is UNKNOWN, never "no consumers".
  mapfile -t hosts < <(become_consumer_hosts)
  if (( ${#hosts[@]} == 0 )); then
    fail "could not enumerate the consumers of $VAULT_BECOME_PATH"
    info "    ansible-inventory -i ansible/inventory/inventory.ini --list | jq '.ssh_targets'"
    info "Without that list there is no measurement, and without a measurement the"
    info "window must stay open."
    printf '\n'; return
  fi

  printf '    %-28s %-18s %s\n' "CONSUMER" "shadow sha256[0:16]" "VERDICT"
  printf '    %-28s %-18s %s\n' "----------------------------" "------------------" "-------"
  for host in "${hosts[@]}"; do
    total=$(( total + 1 ))
    if [[ "$host" == "$SSH_TARGET_CONTAINER" ]] && ssh_target_running; then
      shadow="$(target_shadow_field)"
      sd="$(printf '%s' "$shadow" | digest16)"
      shadow=""
      if [[ -n "$sd" && "$sd" == "$vd" ]]; then
        printf '    %-28s %-18s %s\n' "$host" "$sd" "on N"
        on_n=$(( on_n + 1 ))
      else
        printf '    %-28s %-18s %s\n' "$host" "${sd:-<unreadable>}" "NOT on N"
        behind=$(( behind + 1 ))
      fi
    else
      printf '    %-28s %-18s %s\n' "$host" "-" "UNINSPECTABLE"
      unknown=$(( unknown + 1 ))
    fi
  done
  printf '\n'
  info "$total consumer(s): $on_n on N, $behind behind, $unknown uninspectable"
  printf '\n'

  if [[ "$state" == "true" || "$state" == "absent" ]]; then
    if (( behind > 0 || unknown > 0 )); then
      fail "the window is CLOSED and $(( behind + unknown )) consumer(s) are not proven to be on v$v"
      info "that host is STRANDED: it holds a password Vault no longer remembers, and"
      info "no automation in this lab can reach it. Recovery is out of band only -"
      info "./scripts/strand-demo.sh --recover, or in production the console."
    else
      pass "the window is CLOSED and every consumer is proven to be on v$v"
      info "v$prev's ciphertext is gone. Nothing holding read on the data path can"
      info "fetch a retired credential any more - threat-model row 31, closed."
    fi
    printf '\n'; return
  fi

  if (( behind > 0 )); then
    pass "the window is OPEN and $behind consumer(s) are still on an older version"
    info "this is the window DOING ITS JOB, not a defect. Deliver, then re-measure:"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
    info "Do NOT close it while this line reads anything other than 0."
  elif (( unknown > 0 )); then
    pass "the window is OPEN, and $unknown consumer(s) cannot be inspected from here"
    info "an uninspectable consumer is not a caught-up consumer. Leave it open, or"
    info "soft-DELETE v$prev (reversible with vault kv undelete) and wait one full"
    info "change window before destroying anything."
  else
    pass "the window is OPEN and EVERY consumer is proven to be on v$v"
    info "it is safe to close, and closing it is a deliberate operator action:"
    info "    ./scripts/rotate-and-verify.sh --close-window          measure only"
    info "    ./scripts/rotate-and-verify.sh --close-window --yes    destroy v$prev"
    info "ansible-policy has no capability on secret/destroy/${VAULT_BECOME_KV}, so the"
    info "consumer cannot do this to itself. See the capabilities block below."
  fi
  printf '\n'
}

# ── CHECK 6 - MUST FAIL ───────────────────────────────────────────
# A different denial from CHECK 3 in every axis that matters:
#
#            identity     verb    path                        HTTP
#   CHECK 3  ansible      WRITE   secret/data/ansible/become  PUT  403
#   CHECK 6  terraform    READ    secret/data/ssh/deploy      GET  403
#
# CHECK 3 proves a consumer cannot rewrite its own credential. CHECK 6
# proves the split of the KEYPAIR still holds after the keypair has been
# replaced - that the rotation moved the value the policy allows, and did
# not widen the policy.
_terraform_denial_body() {
  local tok="$1" caps caps_meta fp out code

  info "Phase 1 CHECK 3 and Phase 2 CHECK 4 proved this denial before any"
  info "rotation. Repeating it AFTER one is not redundancy: a rotation is the"
  info "moment a policy is most likely to be widened by accident, because"
  info "somebody had to touch the paths to make the new value flow."
  printf '\n'

  # The contrast first. The same identity, the same mount, one character
  # of difference in the path.
  fp="$(VAULT_TOKEN="$tok" vault kv get -field=public_key "$VAULT_SSH_PUB_PATH" 2>/dev/null | ssh_fingerprint_of)"
  if [[ -n "$fp" ]]; then
    pass "terraform CAN read $VAULT_SSH_PUB_PATH  ->  $fp"
    info "that is the key it installed on the host. It is meant to have this."
  else
    fail "terraform cannot read the PUBLIC half either - tf-policy is too NARROW"
    info "every plan will fail. Re-apply it:  ./scripts/configure-phase2.sh"
  fi
  printf '\n'

  # Ask the policy engine BEFORE the read. sys/capabilities-self changes
  # nothing. If the answer is not exactly "deny" the read might SUCCEED,
  # and a successful read here puts a PRIVATE KEY on the terminal and in
  # the scrollback of whatever is recording the demo.
  caps="$(VAULT_TOKEN="$tok" vault token capabilities "$VAULT_SSH_PRIV_DATA_PATH" 2>/dev/null || echo '?')"
  caps_meta="$(VAULT_TOKEN="$tok" vault token capabilities "secret/metadata/ssh/deploy" 2>/dev/null || echo '?')"
  info "terraform capabilities on $VAULT_SSH_PRIV_DATA_PATH : $caps"
  info "terraform capabilities on secret/metadata/ssh/deploy  : $caps_meta"
  info "deny on the metadata path too: Terraform cannot even learn that the"
  info "private key HAS a version history, let alone read one."
  printf '\n'

  if [[ "$caps" != "deny" ]]; then
    fail "expected exactly 'deny'. NOT attempting the read - it might SUCCEED."
    info "a must-fail test that prints a private key when it does not fail is a"
    info "worse outcome than no test. Fix vault/tf-policy.hcl, re-apply it with"
    info "./scripts/configure.sh, then re-run this."
    return
  fi

  out="$(VAULT_TOKEN="$tok" vault kv get "$VAULT_SSH_PRIV_PATH" 2>&1)"; code=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  info "exit code: $code"

  if (( code == 0 )); then
    fail "LEAST PRIVILEGE IS BROKEN - the terraform token READ the private key."
    fail "Treat the key as compromised. Rotate it, and fix the policy first:"
    info "    vault policy read tf-policy"
    info "    ./scripts/configure.sh    then    make rotate-keys"
  elif printf '%s' "$out" | grep 'permission denied' >/dev/null; then
    pass "denied with 403 permission denied - the keypair is still split after the rotation"
    info "the same denial through Terraform itself:  make tf-deny"
    info "and the audit line it just wrote is a SIEM rule: a machine identity"
    info "reaching for a credential that belongs to a different machine identity."
  else
    fail "the read failed, but NOT with 'permission denied'. Read the error above:"
    info "that is a connectivity or path problem, not a policy proof."
  fi
}

check_terraform_still_denied() {
  check_header "TERRAFORM reads the ROTATED private key  (MUST FAIL)"

  # Minted and revoked inside this function so that main() and cleanup()
  # from 4.1 are not touched. The wrapper always revokes, whichever
  # branch the body returns from.
  local tf_token=""
  tf_token="$(login_as terraform 2>/dev/null)"
  if [[ -z "$tf_token" ]]; then
    fail "terraform AppRole login failed - the denial cannot be measured from the"
    fail "denied identity's own point of view, and measuring it from the operator's"
    fail "would prove nothing."
    info "check:  vault read auth/approle/role/terraform"
    info "secret_id_num_uses=1, so a stale SecretID in your shell is not the cause."
    printf '\n'; return
  fi

  _terraform_denial_body "$tf_token"

  VAULT_TOKEN="$tf_token" vault token revoke -self >/dev/null 2>&1
  printf '\n'
}
# ══════════════════════════════════════════════════════════════════
# the check list
#
# ==================================================================
# PHASE 4.3 - CHECKS 7 and 8
#
# Appended through the contract 4.1 wrote into this file: functions go
# ABOVE the APPEND POINT marker, names go on the END of the CHECKS array,
# numbers are assigned at run time by check_header. CHECK 3 is still
# CHECK 3 and CHECK 6 is still CHECK 6, which is what
# docs/phase4-rotation.md and the report cite.
# ==================================================================

# -- CHECK 7 -------------------------------------------------------
# The identity everything in this repo runs as. Measured from the token
# in this shell, because that is the identity that actually did the work
# - a capability table taken with a different token describes a different
# identity.
#
# Three assertions, and the third is the one that earns its place:
#   a. it is not root, and its token expires
#   b. every capability DECLARED in vault/operator-policy.hcl is LIVE,
#      and every path in operator_must_deny reports deny
#   c. the LIVE machine policies still deny what their own must-fails
#      depend on - the detective control for the one escalation
#      operator-policy still carries (it can rewrite tf-policy)
check_operator_is_not_root() {
  check_header "the operator identity is SCOPED, and it is not root"

  local json pol ttl disp
  json="$(vault token lookup -format=json 2>/dev/null)"
  if [[ -z "$json" ]]; then
    fail "VAULT_TOKEN does not look itself up - there is no identity to check"
    info "    source ./scripts/operator-env.sh"
    printf '\n'; return
  fi
  pol="$(printf  '%s' "$json" | jq -r '.data.policies | join(",")')"
  ttl="$(printf  '%s' "$json" | jq -r '.data.ttl')"
  disp="$(printf '%s' "$json" | jq -r '.data.display_name')"

  info "$(printf '%-22s %s' 'display_name' "$disp")"
  info "$(printf '%-22s %s' 'policies'     "[$pol]")"
  info "$(printf '%-22s %ss' 'ttl'         "$ttl")"

  case ",$pol," in
    *,root,*)
      fail "this token carries ROOT. Phase 4.3 is not done."
      info "    ./scripts/configure-operator.sh"
      info "    source ./scripts/operator-env.sh"
      printf '\n'; return ;;
    *)
      pass "not root" ;;
  esac

  case ",$pol," in
    *,${OPERATOR_POLICY},*) pass "carries ${OPERATOR_POLICY}" ;;
    *) fail "does not carry ${OPERATOR_POLICY} - policies=[$pol]"
       info "    ./scripts/configure-operator.sh   # re-applies policy and user" ;;
  esac

  # A root token has ttl 0 and no expiry. So does a badly configured
  # service token, which is the reason this is asserted separately from
  # the policy check.
  if [[ "$ttl" == "0" ]]; then
    fail "ttl=0 - this token never expires"
  else
    pass "ttl is finite (${ttl}s) - the credential ages out on its own"
  fi

  # -- b. declared vs live -----------------------------------------
  # DECLARED must be a SUBSET of LIVE, not equal to it: the built-in
  # `default` policy is attached as well and legitimately adds
  # capabilities on some of these paths. A DECLARED capability that is
  # not live means the file was edited and never applied.
  local p want live c gap=0 n=0
  while IFS=$'\t' read -r p want; do
    [[ -n "$p" ]] || continue
    n=$(( n + 1 ))
    live="$(vault token capabilities "$p" 2>/dev/null || printf '?')"
    for c in ${want//,/ }; do
      # `vault token capabilities` prints its list COMMA-SPACE separated:
      #   create, read, update
      # The guard needs a space on BOTH sides of $c so that `read` cannot
      # match inside `create`, so a bare `case " $live "` only ever matches
      # the LAST element. Normalise the commas away first.
      case " ${live//,/ } " in
        *" $c "*) : ;;
        *) gap=$(( gap + 1 ))
           info "$(printf '%-46s declared %-18s live %s' "$p" "$want" "$live")" ;;
      esac
    done
  done < <(policy_file_paths "$OPERATOR_POLICY_FILE")

  if (( n == 0 )); then
    fail "parsed 0 path blocks out of $OPERATOR_POLICY_FILE"
  elif (( gap == 0 )); then
    pass "all $n declared paths are live on this token - the policy file IS the policy"
  else
    fail "$gap declared capability/capabilities across $n paths are NOT live"
    info "the file was edited but not applied:  ./scripts/configure-operator.sh"
  fi

  # -- the deliberate holes ----------------------------------------
  local d denied=0 leaked=0
  while IFS= read -r d; do
    [[ -n "$d" ]] || continue
    live="$(vault token capabilities "$d" 2>/dev/null || printf '?')"
    if [[ "$live" == "deny" ]]; then
      denied=$(( denied + 1 ))
    else
      leaked=$(( leaked + 1 ))
      info "$(printf '%-46s MUST be deny, is %s' "$d" "$live")"
    fi
  done < <(operator_must_deny)

  if (( leaked == 0 )); then
    pass "all $denied deliberate holes report deny - no wildcard, no sudo, no token minting"
  else
    fail "$leaked path(s) that must be denied are NOT"
  fi

  live="$(vault token capabilities "sys/policies/acl/${OPERATOR_POLICY}" 2>/dev/null || printf '?')"
  if [[ "$live" == "read" ]]; then
    pass "sys/policies/acl/${OPERATOR_POLICY} is exactly [read] - it can see its own scope, not change it"
  else
    fail "sys/policies/acl/${OPERATOR_POLICY} reports [$live], expected exactly [read]"
    info "an identity that can rewrite its own policy has every capability, eventually."
  fi

  # -- c. the LIVE machine policies --------------------------------
  # This is the compensating control for the escalation operator-policy
  # DOES still carry: it can write tf-policy and ansible-policy, so it
  # could widen a machine role and then log in as it. Nothing prevents
  # that. This DETECTS it, against the live policy rather than the file
  # in git - because the file in git is not what Vault enforces.
  local live_tf live_ans bad=0
  live_tf="$(vault policy read tf-policy 2>/dev/null || true)"
  live_ans="$(vault policy read ansible-policy 2>/dev/null || true)"

  if [[ -z "$live_tf" || -z "$live_ans" ]]; then
    fail "cannot read the live tf-policy and ansible-policy - this check cannot run"
    printf '\n'; return
  fi

  # grep -F ... >/dev/null, never grep -q in a pipeline: grep -q exits on
  # the first match, the upstream dies of SIGPIPE and pipefail then reports
  # failure on a SUCCESSFUL match. That trap cost two rounds in 4.2.
  if printf '%s' "$live_tf" | grep -E '^path "secret/data/ssh/deploy"' >/dev/null; then
    fail "the LIVE tf-policy GRANTS secret/data/ssh/deploy - CHECK 6's denial cannot hold"
    bad=1
  fi
  if printf '%s' "$live_tf" | grep -E '^path "secret/(data|metadata)/ansible/become"' >/dev/null; then
    fail "the LIVE tf-policy GRANTS the become password - CHECK 3 in verify-phase3.sh cannot hold"
    bad=1
  fi
  if printf '%s' "$live_tf$live_ans" | grep -F '"sudo"' >/dev/null; then
    fail "a LIVE machine policy carries sudo - no machine identity in this lab should"
    bad=1
  fi
  # NOT "any wildcard": tf-policy legitimately carries
  # path "sys/leases/revoke/*", which is a lease id it already holds and
  # is argued in vault/tf-policy.hcl. The dangerous ones are a bare "*",
  # or a wildcard on the three prefixes that would hand over secrets,
  # authentication or policy management. Asserting "no wildcard at all"
  # failed on the CORRECT policy the first time this check was run, which
  # is the right way round to find that out.
  if printf '%s' "$live_tf$live_ans"      | grep -E '^path "(\*|secret/[^"]*\*|auth/[^"]*\*|sys/policies/[^"]*\*)"' >/dev/null; then
    fail "a LIVE machine policy carries a wildcard on *, secret/, auth/ or sys/policies/"
    bad=1
  fi
  if (( bad == 0 )); then
    pass "the LIVE tf-policy and ansible-policy still deny what their must-fails depend on"
    info "operator-policy CAN rewrite both - vault/operator-policy.hcl section 7 names"
    info "that escalation. This line is the detection for it, and it is detective, not"
    info "preventive. The other half is:  ./scripts/incident-response.sh policy-writes"
  fi
  printf '\n'
}

# -- CHECK 8 -------------------------------------------------------
# THE FORCING FUNCTION. It FAILS while the bootstrap root token is still
# alive, and that is the entire reason it exists: `make verify-all` cannot
# reach 0 failures until the revocation has actually happened. Reading a
# policy file proves nothing; a dead token is a fact.
check_root_token_is_dead() {
  check_header "the bootstrap root token is DEAD"

  if [[ ! -s "$INIT_FILE" ]]; then
    fail "$INIT_FILE is missing - cannot tell whether a root token is still live"
    info "without it, 3 of 5 shares are also gone and this Vault is unrecoverable."
    printf '\n'; return
  fi

  local root_tok
  root_tok="$(jq -r '.root_token // empty' "$INIT_FILE" 2>/dev/null || true)"

  if [[ -z "$root_tok" ]]; then
    pass "$INIT_FILE carries no .root_token field"
    info "NOTE: absence is not proof of revocation. It proves the string was"
    info "removed from this file, which is hygiene, not a control."
  elif VAULT_TOKEN="$root_tok" vault token lookup >/dev/null 2>&1; then
    fail "the root token in $INIT_FILE STILL AUTHENTICATES"
    info "This check is SUPPOSED to fail until you revoke it, and the gate is"
    info "supposed to stay red until then. In order:"
    info "    ./scripts/configure-operator.sh                  # as root"
    info "    source ./scripts/operator-env.sh"
    info "    ./scripts/configure-operator.sh --probe"
    info "    ...run the whole lab as the operator, then:"
    info "    ./scripts/configure-operator.sh --revoke-root --yes"
    printf '\n'; return
  else
    pass "the root token in $INIT_FILE no longer authenticates - measured, not assumed"
  fi

  # The sentence that keeps this honest. Say it every run.
  info ""
  info "WHAT THIS DOES NOT MEAN. $INIT_FILE is exactly as dangerous as it was:"
  info "3 of its 5 unseal shares still reconstruct a root token through"
  info "'vault operator generate-root'. Revoking root moved the risk from a"
  info "bearer token to a quorum ceremony - on this laptop, a quorum of one."
  info "threat-model rows 1, 42 and 44. The ceremony:"
  info "    ./scripts/configure-operator.sh --recovery"
  printf '\n'
}

# APPEND POINT FOR 4.2 AND 4.3
# Add new check functions ABOVE this comment, then append their names to
# the END of the array below. Do not reorder and do not renumber: CHECK 3
# is cited by number in docs/phase4-rotation.md and in the report.
CHECKS=(
  check_rotation_landed
  check_proof_is_fresh
  check_consumer_cannot_write
  check_keypair_is_one_source_of_truth
  check_rotation_window_state
  check_terraform_still_denied
  check_operator_is_not_root
  check_root_token_is_dead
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
    banner "PHASE 4.3 VERIFIED - rotation, keypair, window, both denials, and root is gone"
  else
    banner "PHASE 4.3 FAILED - see FAIL lines above"
  fi
  return $RC
}

main "$@"
