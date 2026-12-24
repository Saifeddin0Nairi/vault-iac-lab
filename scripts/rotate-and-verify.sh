#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/rotate-and-verify.sh — ONE command, one rotation, proven.
#
#   PHASE 4.1: the become password.
#   PHASE 4.2: the SSH keypair, and closing the rotation window.
#
#   Three modes in one script because they are three steps of ONE
#   lifecycle, and the ORDER between them is the thing that has to be got
#   right. Keys first, become second, close the window last and only once
#   every consumer has been measured.
#
#   ./scripts/rotate-and-verify.sh                  rotate the become password
#   ./scripts/rotate-and-verify.sh --keys           rotate the SSH keypair  [4.2]
#   ./scripts/rotate-and-verify.sh --close-window   destroy version N-1     [4.2]
#   ./scripts/rotate-and-verify.sh --dry-run        print the plan. No change.
#   ./scripts/rotate-and-verify.sh --help
#
# WHY A ROTATION NEEDS A SCRIPT AT ALL
#
#   Rotation is not "write a new value". It is an ORDERING problem across
#   every consumer of the credential, and Phase 3 proved what happens when
#   the order is wrong: the credential required to deliver the new
#   credential is the old credential, and rotating is what took it away.
#
#     TASK [Bootstrap python3 on the target]
#     [ERROR]: Task failed: Incorrect sudo password
#
#   ansible/playbook.yml already solves that with a rotation WINDOW —
#   PLAY 1 fetches version N and N-1, PLAY 2 probes with N and falls back
#   to N-1 for one run. This script does not reinvent it. It sequences it,
#   and it proves afterwards that the new value actually arrived.
#
# WHAT ROTATES, AND WHAT DOES NOT       (docs/phase4-rotation.md §1)
#
#   secret/ansible/become     PUSH. The consumer is the target's
#                             /etc/shadow. Nothing reaches it except an
#                             Ansible run. THIS is what 4.1 rotates.
#
#   database/creds/terraform  nothing to do, ever. It is DYNAMIC: every
#                             terraform walk mints a fresh 1h PostgreSQL
#                             role and Vault revokes it on close.
#                             Rotation is its steady state.
#
#   secret/db/creds           pull-only, and its single consumer is
#   secret/ssh/deploy(-pub)   terraform/insecure-demo. Not separable from
#                             the keypair, because configure.sh --rotate
#                             rewrites both in one call. 4.2.
#
# Numbered CHECKs, fail-fast preflight, a readable next command on every
# failure, exit 0 only if every step behaved. Safe to run repeatedly.
#
# Requires: source ~/.vault-lab/env.sh
# ══════════════════════════════════════════════════════════════════
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

RC=0
DRY_RUN=0
ALLOW_DIRTY=0
SKIP_PRECHECK=0

# PHASE 4.2. become | keys | close-window. main() below IS the become
# path and is untouched; the other two are appended before it and
# dispatched at the very bottom of this file.
MODE="become"
ASSUME_YES=0

# PHASE 4.2. The become path and the key path run the same two functions
# at different points in their own numbered sequences. The header is
# therefore a variable, and its DEFAULT is 4.1's exact string - so `make
# rotate` prints what it has always printed. main_keys() overrides both.
# An empty ANSIBLE_STEP_HEADER means "the caller already printed one".
ANSIBLE_STEP_HEADER="STEP 3 — one Ansible run delivers it to the host"
ZERO_TOUCH_HEADER="CHECK 6 — ZERO TOUCH: the rotation changed no file in this repository"

pass() { printf '%s  PASS%s  %s\n' "$C_OK"  "$C_RESET" "$*"; }
fail() { printf '%s  FAIL%s  %s\n' "$C_ERR" "$C_RESET" "$*"; RC=1; }
info() { printf '    %s\n' "$*"; }
step() { printf '\n'; hr; printf '  %s\n' "$*"; hr; }

# BEFORE and AFTER snapshots. Flat variables rather than arrays so that
# every value is visible in `set -x` output and nothing depends on a bash
# version feature. Nothing here is a secret: two are digests, the rest is
# metadata that returns no value at all.
B_VERSION=""; B_DIGEST=""; B_SHADOW=""; B_PREV=""; B_STARTED=""; B_STAMP=""
A_VERSION=""; A_DIGEST=""; A_SHADOW=""; A_PREV=""; A_STARTED=""; A_STAMP=""

usage() {
  cat <<'USAGE'
rotate-and-verify.sh — rotate a credential and prove it reached its consumer.

  (no flag)        rotate secret/ansible/become, drive Ansible through the
                   rotation window, and verify every step. This is 4.1.

  --dry-run        print the plan and the BEFORE table. Change nothing.
  --allow-dirty    proceed with uncommitted changes. The zero-touch proof
                   (CHECK 6) cannot pass with this set, and says so.
  --skip-precheck  do not require the target to already be in sync with
                   Vault. Use only when deliberately rotating a broken lab.
  --keys           rotate the SSH keypair. READ section 4 of
                   docs/phase4-rotation.md first: it REPLACES the target
                   container, because PUBLIC_KEY is an element of
                   docker_container.env and env is ForceNew. It also
                   rewrites secret/db/creds, because configure.sh --rotate
                   does both in one call and has no flag for one.
  --close-window   destroy version N-1 of the become password, but only
                   after MEASURING that every consumer is on N. Destroy is
                   irreversible, so it refuses without --yes.
  --yes            arm --close-window. Ignored by every other mode.
  --help

Requires an authenticated session:  source ~/.vault-lab/env.sh
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)       DRY_RUN=1;       shift ;;
    --allow-dirty)   ALLOW_DIRTY=1;   shift ;;
    --skip-precheck) SKIP_PRECHECK=1; shift ;;
    --become)        shift ;;   # accepted and ignored: 4.1 has one mode
    --keys)
      # PHASE 4.2. The refusal that stood here is gone. The six-step
      # sequence it used to print is rotate_keys() below, in that order,
      # and docs/phase4-rotation.md section 4 is its runbook.
      MODE="keys"; shift
      ;;
    --close-window)
      # Deliberately a mode of its own and NOT a step of --keys. Rotating
      # opens a window; closing one is a different decision, on a
      # different day, and it destroys data that cannot be undeleted.
      MODE="close-window"; shift ;;
    --yes)           ASSUME_YES=1;    shift ;;
    -h|--help)       usage; exit 0 ;;
    *)               die "unknown argument: $1  (try --help)" ;;
  esac
done

# ══════════════════════════════════════════════════════════════════
# CHECK 0 — preflight. Refuse to rotate a lab that is already broken:
# you cannot tell "the rotation broke it" from "it was already broken".
# ══════════════════════════════════════════════════════════════════
check_preflight() {
  step "CHECK 0 — preflight"

  require_cmd vault jq docker git ansible-playbook
  require_token
  require_docker

  if ! seal_status_json >/dev/null 2>&1; then
    warn "no Vault API at $VAULT_ADDR — the container is not running."
    die  "start it:  ./scripts/bootstrap.sh --auto-unseal"
  fi
  if vault_sealed; then
    warn "Vault is SEALED. The file backend keeps the encrypted data and never the master key."
    die  "unseal it:  ./scripts/bootstrap.sh --auto-unseal  &&  source $ENV_FILE"
  fi
  pass "Vault reachable and unsealed at $VAULT_ADDR"

  local pol
  pol="$(vault token lookup -format=json 2>/dev/null | jq -r '.data.policies | join(",")')" \
    || die "VAULT_TOKEN is set but rejected — source $ENV_FILE"
  pass "token accepted  policies=[$pol]"

  become_secret_exists \
    || die "$VAULT_BECOME_PATH does not exist. Run: ./scripts/configure-phase3.sh"
  pass "$VAULT_BECOME_PATH exists at version $(kv_version "$VAULT_BECOME_PATH")"

  if ! ssh_target_running; then
    fail "container $SSH_TARGET_CONTAINER is not running — there is nothing to rotate ONTO"
    info "Terraform owns it:  make tf-plan && make tf-apply"
    die  "aborting"
  fi
  pass "target $SSH_TARGET_CONTAINER running, started $(target_started_at)"

  # The zero-touch claim is "the repo did not change". That is only
  # meaningful measured against a clean tree.
  local dirty
  dirty="$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null | wc -l)"
  if (( dirty == 0 )); then
    pass "working tree clean — the zero-touch proof has a baseline"
  elif (( ALLOW_DIRTY )); then
    warn "$dirty uncommitted change(s), --allow-dirty given. CHECK 6 cannot pass."
  else
    fail "$dirty uncommitted change(s). Commit or stash them first:  git status"
    info "the point of this script is to prove a rotation changes NO file."
    die  "aborting  (--allow-dirty to override, at the cost of CHECK 6)"
  fi

  # Is the lab in the state Phase 3 leaves it in?
  if (( SKIP_PRECHECK )); then
    warn "--skip-precheck: not checking that the target is already in sync with Vault"
    return
  fi
  local vhash shadow
  vhash="$(vault kv get -field=password_hash "$VAULT_BECOME_PATH" 2>/dev/null)"
  shadow="$(target_shadow_field)"
  if [[ -n "$vhash" && "$vhash" == "$shadow" ]]; then
    pass "the target already holds the CURRENT become password — a known-good start"
  else
    fail "the target's /etc/shadow does NOT match the current $VAULT_BECOME_PATH"
    info "most likely the container has started since the last play: the image's init"
    info "script resets the deploy password to a random 8-character value nobody holds."
    info "started: $(target_started_at)"
    info "fix it first, so that what changes next is the ROTATION and not the backlog:"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
    die  "aborting  (--skip-precheck to rotate anyway)"
  fi
  vhash=""; shadow=""
}

# ══════════════════════════════════════════════════════════════════
# Snapshots. Nothing below reads a cleartext credential. The two
# digests are sha256 of a value that is never displayed; the rest comes
# from KV metadata, which returns no value at all.
# ══════════════════════════════════════════════════════════════════
snapshot_before() {
  B_VERSION="$(kv_version "$VAULT_BECOME_PATH")"
  B_DIGEST="$(vault kv get -field=password_hash "$VAULT_BECOME_PATH" 2>/dev/null | tr -d '\n' | digest16)"
  B_SHADOW="$(target_shadow_field | digest16)"
  B_PREV="$(kv_version_destroyed "$VAULT_BECOME_PATH" "$(( ${B_VERSION:-1} - 1 ))")"
  B_STARTED="$(target_started_at)"
  B_STAMP="$(target_stamp_configured_at)"
}

snapshot_after() {
  A_VERSION="$(kv_version "$VAULT_BECOME_PATH")"
  A_DIGEST="$(vault kv get -field=password_hash "$VAULT_BECOME_PATH" 2>/dev/null | tr -d '\n' | digest16)"
  A_SHADOW="$(target_shadow_field | digest16)"
  A_PREV="$(kv_version_destroyed "$VAULT_BECOME_PATH" "$(( ${A_VERSION:-1} - 1 ))")"
  A_STARTED="$(target_started_at)"
  A_STAMP="$(target_stamp_configured_at)"
}

print_snapshot() {
  printf '    %-40s %s\n' "secret/ansible/become version"       "${1:-?}"
  printf '    %-40s %s\n' "  password_hash  sha256[0:16]"       "${2:-?}"
  printf '    %-40s %s\n' "target /etc/shadow  sha256[0:16]"    "${3:-?}"
  printf '    %-40s %s\n' "previous version destroyed?"         "${4:-?}"
  printf '    %-40s %s\n' "target StartedAt"                    "${5:-?}"
  printf '    %-40s %s\n' "stamp configured_at"                 "${6:-?}"
}

# ══════════════════════════════════════════════════════════════════
run_or_die() {
  local what="$1"; shift
  log "\$ $*"
  if "$@"; then
    pass "$what"
  else
    fail "$what — the command above exited non-zero"
    die  "aborting mid-rotation. Read the error, fix it, then re-run this script."
  fi
}

rotate_become() {
  step "STEP 2 — write a new version of $VAULT_BECOME_PATH"
  info "configure-phase3.sh holds the operator token. ansible-policy has READ and"
  info "nothing else, so the consumer cannot rotate its own credential — which is"
  info "what CHECK 3 of verify-phase4.sh proves with a write that returns 403."

  run_or_die "a new version written" "$SCRIPT_DIR/configure-phase3.sh" --rotate

  local v prev destroyed
  v="$(kv_version "$VAULT_BECOME_PATH")"
  if [[ -n "$B_VERSION" && -n "$v" && "$v" -gt "$B_VERSION" ]]; then
    pass "$VAULT_BECOME_PATH  v${B_VERSION} -> v${v}"
  else
    fail "the version did not advance (${B_VERSION} -> ${v})"
    return
  fi

  prev=$(( v - 1 ))
  destroyed="$(kv_version_destroyed "$VAULT_BECOME_PATH" "$prev")"
  case "$destroyed" in
    false)
      pass "version ${prev} is still readable — THE ROTATION WINDOW IS OPEN"
      info "that is what lets PLAY 2 reach a host that has not caught up yet."
      info "closing it is Phase 4.2:  vault kv destroy -versions=${prev} $VAULT_BECOME_PATH"
      ;;
    true|absent)
      warn "version ${prev} is ${destroyed} — there is NO fallback for this rotation."
      warn "If the target has not already taken v${v}, no automation in this lab can"
      warn "reach it. The out-of-band route is the container's own init script:"
      warn "    docker restart $SSH_TARGET_CONTAINER && sleep 5"
      ;;
    *)
      fail "cannot read the state of version ${prev} — check: vault kv metadata get $VAULT_BECOME_PATH"
      ;;
  esac
}

drive_ansible() {
  [[ -n "$ANSIBLE_STEP_HEADER" ]] && step "$ANSIBLE_STEP_HEADER"
  info "this is the zero-touch half. No file in this repo changed; the play reads"
  info "whatever version Vault currently holds, and PLAY 2 probes with it first."
  log  "\$ source ./scripts/ansible-approle-env.sh && cd ansible && ansible-playbook playbook.yml"
  printf '\n'

  local rc
  (
    # A subshell so the throwaway ssh-agent and the exported SecretID never
    # outlive this step. The helper refuses to be executed rather than
    # sourced, which is why this is `source` and not a call.
    # The directive below deliberately points at /dev/null rather than at
    # the real file. ansible-approle-env.sh re-sources lib/common.sh, so a
    # followed source makes the analyser think REPO_ROOT and VAULT_ADDR were
    # "modified in a subshell" and flag every later use with SC2031. They are
    # not modified out here - the subshell is the whole point. The helper is a
    # top-level script and gets checked on its own by verify-all.sh section B.
    # shellcheck source=/dev/null
    source "$SCRIPT_DIR/ansible-approle-env.sh" || exit 90
    cd "$REPO_ROOT/ansible" || exit 91
    ansible-playbook playbook.yml
    rc=$?
    if [[ -n "${VAULT_LAB_AGENT_PID:-}" ]]; then
      SSH_AGENT_PID="$VAULT_LAB_AGENT_PID" ssh-agent -k >/dev/null 2>&1
    fi
    exit "$rc"
  )
  rc=$?
  printf '\n'

  case "$rc" in
    0)
      pass "the play completed — the host now holds what Vault holds"
      ;;
    90)
      fail "could not mint a SecretID for the ansible AppRole"
      info "secret_id_num_uses=1: one source, one run. Check: vault read auth/approle/role/ansible"
      ;;
    91)
      fail "could not enter $REPO_ROOT/ansible"
      ;;
    *)
      fail "ansible-playbook exited $rc"
      info "if PLAY 2 said it accepts neither the current nor the previous version,"
      info "this host is OUTSIDE the rotation window. Recover out of band — the"
      info "image re-appends NOPASSWD on every start, which is the only path left:"
      info "    docker restart $SSH_TARGET_CONTAINER && sleep 5"
      info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
      ;;
  esac
}

# ══════════════════════════════════════════════════════════════════
# The proofs
# ══════════════════════════════════════════════════════════════════
prove_it_changed() {
  step "CHECK 5 — the new value reached the consumer, and nothing was printed"

  if [[ "$B_VERSION" == "$A_VERSION" ]]; then
    fail "the version did not change ($B_VERSION) — nothing rotated"
    printf '\n'; return
  fi

  if [[ "$B_DIGEST" != "$A_DIGEST" ]]; then
    pass "the stored hash CHANGED   v${B_VERSION} ${B_DIGEST}  ->  v${A_VERSION} ${A_DIGEST}"
  else
    fail "the version advanced but the hash digest did not — the write did not take"
  fi

  if [[ "$A_SHADOW" == "$A_DIGEST" ]]; then
    pass "the target's /etc/shadow now holds the NEW hash, byte for byte"
    info "  before: shadow=${B_SHADOW}  vault=${B_DIGEST}"
    info "  after : shadow=${A_SHADOW}  vault=${A_DIGEST}"
    info "Vault wrote it, Ansible carried it, and no file in this repo mentions either."
  else
    fail "the target is NOT on the new hash: shadow=${A_SHADOW} vault=${A_DIGEST}"
    info "run the play:  source ./scripts/ansible-approle-env.sh && make ansible-run"
  fi
  printf '\n'
}

prove_zero_touch() {
  step "$ZERO_TOUCH_HEADER"

  local dirty
  dirty="$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null || true)"
  if [[ -z "$dirty" ]]; then
    pass "git status --porcelain is EMPTY after a full rotation"
    info "no playbook edited, no inventory edited, no variable re-typed. Ansible"
    info "reads the value from Vault at run time, so a new credential flows"
    info "through unchanged code."
  else
    fail "the working tree is dirty after the rotation:"
    printf '%s\n' "$dirty" | sed 's/^/        /'
    info "state, plan and log files are gitignored and must never appear here."
  fi

  if [[ -f "$REPO_ROOT/phase4-manifest.sha256" ]]; then
    local bad
    bad="$( (cd "$REPO_ROOT" && sha256sum -c phase4-manifest.sha256 2>/dev/null | grep -c ': FAILED') || true )"
    if [[ "$bad" == "0" ]]; then
      pass "phase4-manifest.sha256: every shipped file byte-identical to what was delivered"
    else
      fail "$bad file(s) differ from phase4-manifest.sha256"
      info "see which:  cd $REPO_ROOT && sha256sum -c phase4-manifest.sha256 | grep FAILED"
    fi
  else
    warn "no phase4-manifest.sha256 — file integrity unverified"
  fi
  printf '\n'
}

prove_no_drift_during() {
  step "CHECK 7 — did the target start underneath the measurement?"
  info "the image's init script runs on EVERY container start: it re-appends the"
  info "NOPASSWD sudoers line AND resets the deploy password to a random 8-character"
  info "value nobody holds. A before/after comparison that straddles an unnoticed"
  info "start is measuring the start, not the rotation."
  printf '\n'
  info "StartedAt is the field. RestartCount is NOT: a daemon-level restart leaves"
  info "it at 0 while StartedAt moves, so it would report no drift through exactly"
  info "the event that caused the drift."
  printf '\n'
  info "  before: $B_STARTED"
  info "  after : $A_STARTED"

  if [[ -n "$A_STARTED" && "$B_STARTED" == "$A_STARTED" ]]; then
    pass "same start time — the before/after comparison is valid"
  else
    fail "the container STARTED during this rotation"
    info "re-run the play and re-run this script before you screenshot anything:"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
    info "    ./scripts/rotate-and-verify.sh"
  fi
  printf '\n'
}

prove_stamp_is_fresh() {
  step "CHECK 8 — the stamp describes THIS container, not a previous one"
  info "/etc/vault-lab-phase3.stamp is written as root by PLAY 2, and CHECK 4 of"
  info "verify-phase3.sh treats its existence as proof of a privileged write."
  info "/etc lives in the container layer and survives a start, so the stamp"
  info "outlives the state it describes. An artefact proving something happened"
  info "once is not proof that it is still true."
  printf '\n'
  info "  stamp configured_at : ${A_STAMP:-<absent>}"
  info "  container StartedAt : ${A_STARTED:-<unknown>}"

  if [[ -z "$A_STAMP" || -z "$A_STARTED" ]]; then
    fail "cannot read one of the two — freshness unproven"
    printf '\n'; return
  fi
  local s b
  s="$(date -d "$A_STAMP"   +%s 2>/dev/null || echo '')"
  b="$(date -d "$A_STARTED" +%s 2>/dev/null || echo '')"
  if [[ -z "$s" || -z "$b" ]]; then
    fail "could not parse one of those timestamps — freshness unproven"
  elif (( s >= b )); then
    pass "the stamp was written AFTER this container started — it describes the live state"
  else
    fail "the stamp predates this container's current start: it is STALE"
    info "everything it asserts was undone $(( (b - s) / 60 )) minute(s) after it was written."
    info "fix:  source ./scripts/ansible-approle-env.sh && make ansible-run"
  fi
  printf '\n'
}

# ==================================================================
# PHASE 4.2 - THE SSH KEYPAIR
#
# The six-step sequence the --keys refusal used to print, implemented in
# that order. Read docs/phase4-rotation.md section 4 before running it.
#
# WHY THIS ONE IS HARDER THAN THE BECOME PASSWORD
#
#   The become password has a WINDOW: PLAY 1 fetches N and N-1 and PLAY 2
#   falls back. The key has none. Ansible authenticates with the key
#   BEFORE sudo is ever reached, so a host that has not taken the new
#   public key is unreachable, not merely un-sudo-able, and nothing in
#   playbook.yml covers that.
#
#   The way out is not a second window. It is that the PUBLIC half is
#   pushed by Terraform through docker_container.env, and env is ForceNew
#   on kreuzwerker/docker: the container is REPLACED, comes back with the
#   new key already in place, and comes back factory-fresh — passwordless
#   sudo, no python3, no stamp, a random deploy password nobody holds and
#   brand-new SSH host keys. The single Ansible run at the end repairs all
#   of that in one pass.
#
#   So the keypair is not rotated in place. The host is REPROVISIONED,
#   which is the honest production analogue, and the cost is stated rather
#   than hidden: see prove_replacement_was_intended below.
# ══════════════════════════════════════════════════════════════════

# BEFORE (KB_) and AFTER (KA_). Everything here is PUBLIC — fingerprints
# of public keys, KV version numbers, a container ID — and none of it is
# redacted, because none of it needs to be. That contrast with the become
# path's all-digest table is the point: the private half never leaves
# Vault, so there is nothing here to hide.
KB_FP_PRIV=""; KB_FP_PUB=""; KB_FP_HOST=""; KB_FP_STAMP=""
KB_V_PRIV="";  KB_V_PUB="";  KB_V_DB="";    KB_CID=""
KA_FP_PRIV=""; KA_FP_PUB=""; KA_FP_HOST=""; KA_FP_STAMP=""
KA_V_PRIV="";  KA_V_PUB="";  KA_V_DB="";    KA_CID=""

# -1 unknown, 0 not replaced, 1 replaced. Three states, for the same
# reason kv_version_destroyed has three: "I could not tell" is not "no".
REPLACED=-1
KNOWN_HOSTS_RESET=0

snapshot_keys_before() {
  KB_FP_PRIV="$(vault_pub_fingerprint "$VAULT_SSH_PRIV_PATH")"
  KB_FP_PUB="$(vault_pub_fingerprint "$VAULT_SSH_PUB_PATH")"
  KB_FP_HOST="$(target_public_key_env | ssh_fingerprint_of)"
  KB_FP_STAMP="$(target_stamp_field deploy_public_key | ssh_fingerprint_of)"
  KB_V_PRIV="$(kv_version "$VAULT_SSH_PRIV_PATH")"
  KB_V_PUB="$(kv_version "$VAULT_SSH_PUB_PATH")"
  KB_V_DB="$(kv_version "$VAULT_DB_STATIC_PATH")"
  KB_CID="$(target_container_id)"
}

snapshot_keys_after() {
  KA_FP_PRIV="$(vault_pub_fingerprint "$VAULT_SSH_PRIV_PATH")"
  KA_FP_PUB="$(vault_pub_fingerprint "$VAULT_SSH_PUB_PATH")"
  KA_FP_HOST="$(target_public_key_env | ssh_fingerprint_of)"
  KA_FP_STAMP="$(target_stamp_field deploy_public_key | ssh_fingerprint_of)"
  KA_V_PRIV="$(kv_version "$VAULT_SSH_PRIV_PATH")"
  KA_V_PUB="$(kv_version "$VAULT_SSH_PUB_PATH")"
  KA_V_DB="$(kv_version "$VAULT_DB_STATIC_PATH")"
  KA_CID="$(target_container_id)"
}

print_keys_snapshot() {
  printf '    %-44s %s\n' "secret/ssh/deploy     fingerprint"  "${1:-<unreadable>}"
  printf '    %-44s %s\n' "secret/ssh/deploy-pub fingerprint"  "${2:-<unreadable>}"
  printf '    %-44s %s\n' "container PUBLIC_KEY  fingerprint"  "${3:-<unreadable>}"
  printf '    %-44s %s\n' "stamp deploy_public_key fingerprint" "${4:-<absent>}"
  printf '    %-44s %s\n' "secret/ssh/deploy     version"      "${5:-?}"
  printf '    %-44s %s\n' "secret/ssh/deploy-pub version"      "${6:-?}"
  printf '    %-44s %s\n' "secret/db/creds       version"      "${7:-?}"
  printf '    %-44s %s\n' "container id"                       "${8:0:12}"
}

# ══════════════════════════════════════════════════════════════════
# CHECK 0 for the key path. Everything CHECK 0 checks for the become
# path, plus the four things only a key rotation can break.
# ══════════════════════════════════════════════════════════════════
check_keys_preflight() {
  step "CHECK 0 — preflight  (key rotation)"

  require_cmd vault jq docker git make terraform ssh-keygen ansible-playbook
  require_token
  require_docker

  if ! seal_status_json >/dev/null 2>&1; then
    warn "no Vault API at $VAULT_ADDR — the container is not running."
    die  "start it:  ./scripts/bootstrap.sh --auto-unseal"
  fi
  if vault_sealed; then
    warn "Vault is SEALED. The file backend keeps the encrypted data and never the master key."
    die  "unseal it:  ./scripts/bootstrap.sh --auto-unseal  &&  source $ENV_FILE"
  fi
  pass "Vault reachable and unsealed at $VAULT_ADDR"

  local pol
  pol="$(vault token lookup -format=json 2>/dev/null | jq -r '.data.policies | join(",")')" \
    || die "VAULT_TOKEN is set but rejected — source $ENV_FILE"
  pass "token accepted  policies=[$pol]"

  # The three KV paths this touches must all exist BEFORE anything is
  # written, or configure.sh --rotate creates a v1 and calls it a rotation.
  local p
  for p in "$VAULT_SSH_PRIV_PATH" "$VAULT_SSH_PUB_PATH" "$VAULT_DB_STATIC_PATH"; do
    vault kv get -format=json "$p" >/dev/null 2>&1 \
      || die "$p does not exist. Run: ./scripts/configure.sh && ./scripts/configure-phase2.sh"
  done
  pass "all three KV paths exist  (ssh/deploy v$(kv_version "$VAULT_SSH_PRIV_PATH"), ssh/deploy-pub v$(kv_version "$VAULT_SSH_PUB_PATH"), db/creds v$(kv_version "$VAULT_DB_STATIC_PATH"))"

  # ONE source of truth, before we start. If deploy-pub already disagrees
  # with deploy, the lab is mid-drift and a rotation on top of that is
  # unmeasurable: you could not tell which mismatch the rotation caused.
  local fp_priv fp_pub
  fp_priv="$(vault_pub_fingerprint "$VAULT_SSH_PRIV_PATH")"
  fp_pub="$(vault_pub_fingerprint "$VAULT_SSH_PUB_PATH")"
  if [[ -n "$fp_priv" && "$fp_priv" == "$fp_pub" ]]; then
    pass "secret/ssh/deploy-pub already matches secret/ssh/deploy  ($fp_priv)"
  else
    fail "the keypair has DRIFTED before this rotation started"
    info "  secret/ssh/deploy     : ${fp_priv:-<unreadable>}"
    info "  secret/ssh/deploy-pub : ${fp_pub:-<unreadable>}"
    info "repair it first, so that what changes next is the ROTATION:"
    info "    ./scripts/configure-phase2.sh"
    die  "aborting"
  fi

  if ! ssh_target_running; then
    fail "container $SSH_TARGET_CONTAINER is not running — there is nothing to rotate ONTO"
    info "Terraform owns it:  make tf-plan && make tf-apply"
    die  "aborting"
  fi
  pass "target $SSH_TARGET_CONTAINER running, id $(target_container_id | cut -c1-12), started $(target_started_at)"

  # terraform init is not idempotent-free: without .terraform/ the plan in
  # STEP 3 fails after the Vault write in STEP 1 has already happened,
  # which strands the lab exactly where this script exists to avoid.
  [[ -d "$REPO_ROOT/terraform/.terraform" ]] \
    || die "terraform/ is not initialised. Run this BEFORE rotating anything:  make tf-init"
  pass "terraform/ is initialised"

  local dirty
  dirty="$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null | wc -l)"
  if (( dirty == 0 )); then
    pass "working tree clean — the zero-touch proof has a baseline"
  elif (( ALLOW_DIRTY )); then
    warn "$dirty uncommitted change(s), --allow-dirty given. The zero-touch check cannot pass."
  else
    fail "$dirty uncommitted change(s). Commit or stash them first:  git status"
    info "the point of this script is to prove a rotation changes NO file."
    die  "aborting  (--allow-dirty to override, at the cost of the zero-touch check)"
  fi

  if (( SKIP_PRECHECK )); then
    warn "--skip-precheck: not checking that the host already holds the current public key"
    return
  fi
  local fp_host
  fp_host="$(target_public_key_env | ssh_fingerprint_of)"
  if [[ -n "$fp_host" && "$fp_host" == "$fp_pub" ]]; then
    pass "the running container already holds the CURRENT public key — a known-good start"
  else
    fail "the container's PUBLIC_KEY does not match secret/ssh/deploy-pub"
    info "  container : ${fp_host:-<unreadable>}"
    info "  vault     : ${fp_pub:-<unreadable>}"
    info "the lab is already mid-rotation. Finish that one first:"
    info "    make tf-plan && make tf-apply && make tf-clean-leases"
    die  "aborting  (--skip-precheck to rotate anyway)"
  fi
}

# ══════════════════════════════════════════════════════════════════
# The plan, read as data rather than as prose.
# ══════════════════════════════════════════════════════════════════
inspect_plan_for_replacement() {
  local js actions rp
  [[ -f "$REPO_ROOT/terraform/tfplan" ]] \
    || { fail "no terraform/tfplan — make tf-plan wrote nothing"; return 1; }

  js="$(terraform -chdir="$REPO_ROOT/terraform" show -json tfplan 2>/dev/null)"
  if [[ -z "$js" ]]; then
    warn "could not read the saved plan as JSON on this Terraform build."
    info "read it yourself, and look for the line ending 'forces replacement':"
    info "    terraform -chdir=terraform show tfplan | grep -B4 'forces replacement'"
    return 0
  fi

  actions="$(printf '%s' "$js" \
    | jq -r '.resource_changes[]? | select(.address=="docker_container.ssh_target")
             | .change.actions | join(",")' 2>/dev/null)"
  rp="$(printf '%s' "$js" \
    | jq -r '.resource_changes[]? | select(.address=="docker_container.ssh_target")
             | (.change.replace_paths // []) | map(join(".")) | join(", ")' 2>/dev/null)"

  info "docker_container.ssh_target actions  : ${actions:-<not in this plan>}"
  if [[ -n "$rp" ]]; then
    info "attribute that FORCES the replacement: $rp"
  else
    info "attribute that FORCES the replacement: not reported by this plan JSON"
    info "  read it from the human plan instead:"
    info "    terraform -chdir=terraform show tfplan | grep -B4 'forces replacement'"
  fi

  case "$actions" in
    *delete*create*|*create*delete*)
      pass "the plan REPLACES the container, which is what a key push must do here"
      info "PUBLIC_KEY is an element of docker_container.env, and env is ForceNew on"
      info "kreuzwerker/docker. There is no in-place edit of a container's environment."
      ;;
    update)
      warn "the plan UPDATES the container IN PLACE. A key push cannot do that."
      info "Something else changed. Read the plan before applying it:"
      info "    terraform -chdir=terraform show tfplan"
      ;;
    "")
      warn "docker_container.ssh_target is not in this plan at all."
      info "That means Terraform sees no change — did secret/ssh/deploy-pub actually move?"
      info "    vault kv metadata get secret/ssh/deploy-pub"
      ;;
    *)
      warn "unexpected plan actions for the container: $actions"
      ;;
  esac
  return 0
}

# sshd inside a brand-new container is not listening the instant the apply
# returns. Poll the published port rather than guessing at a sleep.
wait_for_ssh_target() {
  local tries="${1:-30}" i
  for (( i = 1; i <= tries; i++ )); do
    if ssh_target_running \
       && timeout 2 bash -c ": >/dev/tcp/$SSH_TARGET_ADDR/$SSH_TARGET_PORT" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# ══════════════════════════════════════════════════════════════════
# The six steps
# ══════════════════════════════════════════════════════════════════
rotate_keys() {
  step "STEP 1 — write a NEW keypair, and a new secret/db/creds with it"
  warn "configure.sh --rotate rewrites secret/db/creds AND secret/ssh/deploy in ONE"
  warn "call. There is no flag to separate them, so the static database secret is"
  warn "rotated whether you wanted it or not. It is pull-only and nothing"
  warn "authenticates with it, so nothing breaks — but say so, do not discover it."
  run_or_die "a new keypair and a new db/creds written" "$SCRIPT_DIR/configure.sh" --rotate

  local v_priv
  v_priv="$(kv_version "$VAULT_SSH_PRIV_PATH")"
  if [[ -n "$KB_V_PRIV" && -n "$v_priv" && "$v_priv" -gt "$KB_V_PRIV" ]]; then
    pass "$VAULT_SSH_PRIV_PATH  v${KB_V_PRIV} -> v${v_priv}"
  else
    fail "the version did not advance (${KB_V_PRIV} -> ${v_priv})"
    die  "aborting before anything is pushed to a host"
  fi
  warn "RIGHT NOW Vault holds a private key from v${v_priv} and a public key at"
  warn "$VAULT_SSH_PUB_PATH from v${KB_V_PUB}. Nothing says so. STEP 2 repairs it."

  step "STEP 2 — repair secret/ssh/deploy-pub so there is ONE source of truth again"
  run_or_die "deploy-pub rewritten from deploy" "$SCRIPT_DIR/configure-phase2.sh"

  local fp_priv fp_pub
  fp_priv="$(vault_pub_fingerprint "$VAULT_SSH_PRIV_PATH")"
  fp_pub="$(vault_pub_fingerprint "$VAULT_SSH_PUB_PATH")"
  if [[ -n "$fp_priv" && "$fp_priv" == "$fp_pub" ]]; then
    pass "the two paths agree again  ($fp_priv)"
    info "Terraform reads the public path, Ansible reads the private one, and"
    info "playbook.yml PLAY 1 asserts that the agent's key matches the public path."
  else
    fail "deploy-pub still does not match deploy after configure-phase2.sh"
    info "  deploy     : ${fp_priv:-<unreadable>}"
    info "  deploy-pub : ${fp_pub:-<unreadable>}"
    die  "aborting before pushing a key nothing agrees on"
  fi

  step "STEP 3 — push the new PUBLIC key to the host. This REPLACES the container."
  info "PUBLIC_KEY is an element of docker_container.env. env is ForceNew, so there"
  info "is no in-place path: the container is destroyed and recreated. What goes"
  info "with it — python3, the hardened sudoers, the deploy password, the stamp and"
  info "the SSH HOST KEYS — is listed in docs/phase4-rotation.md section 4.3, and"
  info "STEP 6 puts every one of them back in a single run."
  printf '\n'
  run_or_die "terraform plan"  make -C "$REPO_ROOT" --no-print-directory tf-plan
  printf '\n'
  inspect_plan_for_replacement
  printf '\n'
  run_or_die "terraform apply" make -C "$REPO_ROOT" --no-print-directory tf-apply

  # Identity, not a timestamp. A restart moves StartedAt too and needs a
  # different response; only a REPLACEMENT invalidates the host key.
  local cid_after
  cid_after="$(target_container_id)"
  if [[ -z "$KB_CID" || -z "$cid_after" ]]; then
    REPLACED=-1
    fail "cannot read the container id before or after — replacement undetermined"
    info "known_hosts will be left alone. If ssh refuses the host key, do it by hand:"
    info "    ssh-keygen -R '[$SSH_TARGET_ADDR]:$SSH_TARGET_PORT' -f $LAB_KNOWN_HOSTS"
  elif [[ "$KB_CID" != "$cid_after" ]]; then
    REPLACED=1
    pass "the container was REPLACED  ${KB_CID:0:12} -> ${cid_after:0:12}"
  else
    REPLACED=0
    warn "the container was NOT replaced — same id ${KB_CID:0:12}"
    warn "the new public key is therefore NOT on the host, and the next Ansible run"
    warn "will fail at SSH AUTH. Read the plan output above before going further."
  fi

  if ! wait_for_ssh_target 30; then
    fail "$SSH_TARGET_ADDR:$SSH_TARGET_PORT is not accepting connections after 30s"
    info "look:  docker ps --filter name=$SSH_TARGET_CONTAINER  &&  docker logs $SSH_TARGET_CONTAINER"
    die  "aborting before the Ansible run"
  fi
  pass "sshd on $SSH_TARGET_ADDR:$SSH_TARGET_PORT is accepting connections"

  step "STEP 4 — revoke the database logins those two walks leaked"
  info "plan and apply are TWO terraform walks, and the ephemeral resource opens a"
  info "fresh 1h PostgreSQL login on each. Terraform's close does not revoke the"
  info "lease — threat-model row 19. Two walks, two leaked logins, every time."
  run_or_die "leases revoked" make -C "$REPO_ROOT" --no-print-directory tf-clean-leases

  reset_known_hosts_if_replaced

  step "STEP 6 — ONE Ansible run repairs everything the replacement destroyed"
  # The banner above is the only one this step gets. drive_ansible is
  # 4.1's function and prints its own; empty means "already done".
  ANSIBLE_STEP_HEADER=""
  info "python3, the become password from Vault, the hardened sudoers, the stamp."
  info "It logs in with the NEW private key, which is the proof the push landed:"
  info "the old key no longer exists on that host."
  drive_ansible
}

reset_known_hosts_if_replaced() {
  step "STEP 5 — the host key, and why this is conditional"
  info "ansible/ansible.cfg connects with StrictHostKeyChecking=accept-new against"
  info "$LAB_KNOWN_HOSTS. accept-new trusts an UNKNOWN key once and"
  info "REFUSES a CHANGED one — and the refusal is the half that earns its keep."
  printf '\n'

  if (( REPLACED != 1 )); then
    skip "no replacement observed — known_hosts left ALONE"
    info "removing an entry you did not have to remove turns accept-new into"
    info "trust-anything for one connection. It is not a tidy-up step."
    printf '\n'; return
  fi

  info "the container was replaced, so it generated NEW SSH host keys and the next"
  info "connection presents a CHANGED key. Without this line the play fails with"
  info "REMOTE HOST IDENTIFICATION HAS CHANGED, which is ssh being right."
  printf '\n'

  if [[ ! -f "$LAB_KNOWN_HOSTS" ]]; then
    skip "$LAB_KNOWN_HOSTS does not exist — nothing to remove, accept-new will TOFU"
    printf '\n'; return
  fi

  log "\$ ssh-keygen -R \"[$SSH_TARGET_ADDR]:$SSH_TARGET_PORT\" -f $LAB_KNOWN_HOSTS"
  if ssh-keygen -R "[$SSH_TARGET_ADDR]:$SSH_TARGET_PORT" -f "$LAB_KNOWN_HOSTS" >/dev/null 2>&1; then
    KNOWN_HOSTS_RESET=1
    pass "the stale host key is gone — the next connection re-TOFUs the new one"
    info "ssh-keygen leaves the previous file as ${LAB_KNOWN_HOSTS}.old. Host PUBLIC"
    info "keys, so not secret, but delete it when you are done: a stale .old is how"
    info "you end up debugging a key that no host has offered for a week."
  else
    fail "ssh-keygen -R failed"
    info "do it by hand, then re-run:"
    info "    ssh-keygen -R '[$SSH_TARGET_ADDR]:$SSH_TARGET_PORT' -f $LAB_KNOWN_HOSTS"
  fi
  printf '\n'
}

# ══════════════════════════════════════════════════════════════════
# The proofs, key path
# ══════════════════════════════════════════════════════════════════
prove_keys_changed() {
  step "CHECK 3 - the keypair changed, and it is still ONE source of truth"

  if [[ -z "$KA_FP_PRIV" ]]; then
    fail "cannot read a fingerprint for $VAULT_SSH_PRIV_PATH"
    printf '\n'; return
  fi

  if [[ "$KB_FP_PRIV" != "$KA_FP_PRIV" ]]; then
    pass "the keypair in Vault CHANGED   $KB_FP_PRIV  ->  $KA_FP_PRIV"
  else
    fail "the fingerprint did not change — nothing rotated"
  fi

  if [[ "$KA_FP_PRIV" == "$KA_FP_PUB" ]]; then
    pass "secret/ssh/deploy-pub == the public half of secret/ssh/deploy"
  else
    fail "the two Vault paths DISAGREE: ${KA_FP_PRIV} vs ${KA_FP_PUB}"
    info "repair:  ./scripts/configure-phase2.sh"
  fi

  if [[ "$KA_FP_HOST" == "$KA_FP_PUB" ]]; then
    pass "the running container's PUBLIC_KEY is that same key — the push ARRIVED"
    info "this is read back out of docker inspect, not out of the apply's exit code."
  else
    fail "the host is NOT on the new key: container=${KA_FP_HOST:-<unreadable>} vault=${KA_FP_PUB}"
    info "fix:  make tf-plan && make tf-apply && make tf-clean-leases"
  fi

  # sshd's own view. The path is a property of the image, so a miss here
  # is reported and not failed.
  local auth
  auth="$(target_authorized_keys)"
  if [[ -z "$auth" ]]; then
    info "authorized_keys: not found at /config/.ssh or /home/$SSH_TARGET_USER/.ssh"
    info "  (informational — the image decides that path. The SSH login in STEP 6"
    info "   already proved sshd accepts the key.)"
  elif printf '%s\n' "$auth" | ssh_fingerprint_of | grep -F "$KA_FP_PUB" >/dev/null; then
    pass "the key sshd will accept is the key Vault holds"
  else
    info "authorized_keys does not fingerprint to $KA_FP_PUB — look:"
    info "    docker exec $SSH_TARGET_CONTAINER cat /config/.ssh/authorized_keys"
  fi

  if [[ -n "$KA_FP_STAMP" && "$KA_FP_STAMP" == "$KA_FP_PUB" ]]; then
    pass "the stamp PLAY 2 rewrote names this key — the play saw the rotation"
  else
    fail "the stamp names ${KA_FP_STAMP:-<absent>}, not $KA_FP_PUB"
    info "PLAY 2 has not run since the replacement:"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
  fi
  printf '\n'
}

prove_replacement_was_intended() {
  step "CHECK 4 - the container was REPLACED, and that is a PASS here"

  info "On the become path, CHECK 7 FAILS if StartedAt moved: a start resets the"
  info "deploy password, so a before/after table that straddles one is measuring"
  info "the start. On the key path a replacement is the DELIVERY MECHANISM, so"
  info "the same observation gets the opposite verdict. The field that tells the"
  info "two apart is the container ID: a restart keeps it, a replacement does not."
  printf '\n'
  info "  before id : ${KB_CID:0:12}"
  info "  after  id : ${KA_CID:0:12}"

  case "$REPLACED" in
    1)
      pass "replaced, as the plan said it would be"
      if (( KNOWN_HOSTS_RESET )); then
        pass "known_hosts was reset BECAUSE a replacement was observed, not on a schedule"
      else
        warn "a replacement was observed but known_hosts was not reset. If the play"
        warn "failed with REMOTE HOST IDENTIFICATION HAS CHANGED, that is why:"
        info "    ssh-keygen -R '[$SSH_TARGET_ADDR]:$SSH_TARGET_PORT' -f $LAB_KNOWN_HOSTS"
      fi
      ;;
    0)
      fail "NOT replaced — the new public key never reached the host"
      info "read the plan:  terraform -chdir=terraform show tfplan"
      ;;
    *)
      fail "replacement undetermined — the container id could not be read"
      ;;
  esac
  printf '\n'
}

prove_db_creds_rode_along() {
  step "CHECK 5 - secret/db/creds came along, because it had no choice"

  info "configure.sh --rotate writes both paths in one call and offers no flag to"
  info "do only one. That is a property of this repo, not of Vault, and the honest"
  info "handling is to state it and check it rather than to pretend it did not."
  printf '\n'
  info "  secret/db/creds  v${KB_V_DB:-?}  ->  v${KA_V_DB:-?}"

  if [[ -n "$KB_V_DB" && -n "$KA_V_DB" && "$KA_V_DB" -gt "$KB_V_DB" ]]; then
    pass "a new version exists. Nothing authenticates with it: app_rw is not a"
    info "PostgreSQL role, and terraform/main.tf uses database/creds/terraform,"
    info "which is dynamic. Its only consumer is terraform/insecure-demo."
  else
    warn "secret/db/creds did not advance (${KB_V_DB:-?} -> ${KA_V_DB:-?}) — unexpected"
  fi

  # A rotated secret whose old value is still sitting in a state file is
  # not rotated, it is duplicated.
  if [[ -f "$REPO_ROOT/terraform/insecure-demo/terraform.tfstate" ]]; then
    fail "terraform/insecure-demo/terraform.tfstate EXISTS and now holds a STALE password"
    info "the control group wrote the OLD secret/db/creds password to disk in"
    info "cleartext. Rotating the secret in Vault did not reach into that file, and"
    info "it never will. That file is the whole argument for ephemeral resources."
    info "shred it:  make tf-insecure-clean"
  else
    pass "no terraform/insecure-demo/terraform.tfstate — no stale copy of the old password on disk"
  fi
  printf '\n'
}

prove_become_survived_replacement() {
  step "CHECK 6 - the become password survived the factory reset"

  info "the replacement reset /etc/shadow to a random 8-character value nobody"
  info "holds and re-opened passwordless sudo. --keys does not rotate the become"
  info "password, so Vault's version must be UNCHANGED and the host must be back"
  info "on it. That is the whole reason the order is keys first, become second."
  printf '\n'
  info "  secret/ansible/become  v${B_VERSION:-?}  ->  v${A_VERSION:-?}"

  if [[ -n "$B_VERSION" && "$B_VERSION" == "$A_VERSION" ]]; then
    pass "the become password was NOT rotated by this run, as intended"
  else
    warn "the become version changed (${B_VERSION:-?} -> ${A_VERSION:-?}) during a key rotation"
  fi

  if [[ -n "$A_SHADOW" && "$A_SHADOW" == "$A_DIGEST" ]]; then
    pass "the host is back on the CURRENT become password  shadow=$A_SHADOW vault=$A_DIGEST"
    info "one Ansible run delivered the new key AND restored the password. Neither"
    info "value appears in this repo or in this output."
  else
    fail "the host is NOT on the current become password: shadow=${A_SHADOW:-?} vault=${A_DIGEST:-?}"
    info "run the play:  source ./scripts/ansible-approle-env.sh && make ansible-run"
  fi
  printf '\n'
}

# ══════════════════════════════════════════════════════════════════
# PHASE 4.2 — CLOSING THE ROTATION WINDOW
#
# The window exists because playbook.yml PLAY 1 fetches version N-1 and
# PLAY 2 falls back to it. Nothing destroys N-1, so by default the window
# never closes and every become password this lab has ever set stays
# readable at its own version number — threat-model row 31.
#
# Closing it is one command. Earning the right to run it is the work:
# `vault kv destroy` is IRREVERSIBLE, and a consumer still on N-1 when
# N-1 goes away is stranded with no automated way back.
#
# ansible-policy has no capability on secret/destroy/ansible/become, so
# the consumer cannot do this to itself. Closing a window is an operator
# decision, on an operator identity, on a different day.
# ══════════════════════════════════════════════════════════════════

# Prints one row per consumer. Returns 0 only if EVERY consumer was
# inspected and every one of them is on N.
measure_every_consumer() {
  local vhash vd hosts host shadow sd
  local total=0 on_n=0 behind=0 unknown=0

  vhash="$(vault kv get -field=password_hash "$VAULT_BECOME_PATH" 2>/dev/null | tr -d '\n')"
  vd="$(printf '%s' "$vhash" | digest16)"
  vhash=""
  info "vault password_hash sha256[0:16] : $vd"
  printf '\n'

  mapfile -t hosts < <(become_consumer_hosts)
  if (( ${#hosts[@]} == 0 )); then
    fail "could not enumerate the consumers of $VAULT_BECOME_PATH"
    info "    ansible-inventory -i ansible/inventory/inventory.ini --list | jq '.ssh_targets'"
    info "An empty answer means UNKNOWN, not 'no consumers'. Refusing to destroy."
    return 1
  fi

  printf '    %-28s %-18s %s\n' "CONSUMER" "shadow sha256[0:16]" "VERDICT"
  printf '    %-28s %-18s %s\n' "----------------------------" "------------------" "-------"

  for host in "${hosts[@]}"; do
    total=$(( total + 1 ))
    # This lab has exactly one consumer and it is the container Terraform
    # owns, so "inspectable" means "docker exec reaches it". A real fleet
    # needs a real channel; what must NOT change is that a host you cannot
    # measure counts as UNKNOWN and blocks the destroy.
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

  if (( behind > 0 )); then
    printf '\n'
    fail "$behind consumer(s) are NOT on version N. The window is what is keeping"
    fail "them alive. Do not close it."
    info "deliver first, then come back:"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
    return 1
  fi

  if (( unknown > 0 )); then
    printf '\n'
    fail "$unknown consumer(s) could not be inspected."
    info "There is no honest way to destroy N-1 on behalf of a host you cannot"
    info "measure. 'The last run said ok' is not a measurement — it is a memory of"
    info "one. In order of preference:"
    info "  1. make it inspectable, and measure it the way the row above measures"
    info "     the one host this lab can reach"
    info "  2. if it can only attest, require an artefact only the NEW credential"
    info "     could have written — /etc/vault-lab-phase3.stamp is that shape"
    info "  3. if neither: do not destroy. vault kv DELETE -versions=N-1 instead,"
    info "     which is reversible with vault kv undelete, wait one full change"
    info "     window, and destroy only after nothing has complained"
    return 1
  fi

  return 0
}

main_close_window() {
  banner "Phase 4.2 — close the rotation window   ($VAULT_BECOME_PATH)"
  printf '  repo : %s\n' "$REPO_ROOT"
  printf '  vault: %s\n' "$VAULT_ADDR"

  require_cmd vault jq docker
  require_token
  require_docker
  seal_status_json >/dev/null 2>&1 \
    || die "no Vault API at $VAULT_ADDR — ./scripts/bootstrap.sh --auto-unseal"
  vault_sealed && die "Vault is SEALED — ./scripts/bootstrap.sh --auto-unseal && source $ENV_FILE"

  local v prev state
  v="$(kv_version "$VAULT_BECOME_PATH")"
  [[ -n "$v" ]] || die "cannot read the version of $VAULT_BECOME_PATH"

  step "STEP 1 — what is actually open"
  info "current version : v$v"
  if (( v < 2 )); then
    pass "only one version has ever existed — there is no window to close"
    printf '\n'; return 0
  fi
  prev=$(( v - 1 ))
  state="$(kv_version_destroyed "$VAULT_BECOME_PATH" "$prev")"
  info "version v$prev  : $state  (destroyed?)"

  case "$state" in
    true)
      pass "v$prev is already destroyed — the window is CLOSED. Nothing to do."
      info "this is the idempotent answer, not a no-op that hid a failure."
      printf '\n'; return 0
      ;;
    absent)
      pass "v$prev is not in the history at all — nothing to destroy"
      printf '\n'; return 0
      ;;
    false)
      warn "v$prev is READABLE. Anyone holding read on $VAULT_BECOME_DATA_PATH can"
      warn "fetch it with: vault kv get -version=$prev $VAULT_BECOME_PATH"
      warn "That is threat-model row 31, and it is what this command exists to end."
      ;;
    *)
      fail "cannot read the state of v$prev  ($state)"
      die  "check:  vault kv metadata get $VAULT_BECOME_PATH"
      ;;
  esac

  step "STEP 2 — MEASURE every consumer. Not ask. Not assume."
  info "destroy is irreversible, and a consumer still on v$prev when v$prev goes"
  info "away is stranded with no automated way back — ./scripts/strand-demo.sh"
  info "demonstrates exactly that failure on purpose."
  printf '\n'

  if ! measure_every_consumer; then
    printf '\n'
    die "refusing to destroy v$prev"
  fi
  printf '\n'
  pass "every consumer is proven to be on v$v — the window can be closed"

  step "STEP 3 — destroy v$prev"
  if (( DRY_RUN )); then
    info "--dry-run: nothing was destroyed."
    info "the command is:  vault kv destroy -versions=$prev $VAULT_BECOME_PATH"
    printf '\n'
    banner "DRY RUN — the window is still open"
    return 0
  fi
  if (( ! ASSUME_YES )); then
    warn "NOT destroying anything: --yes was not given."
    printf '\n'
    printf '    vault kv destroy -versions=%s %s\n\n' "$prev" "$VAULT_BECOME_PATH"
    info "or re-run this with the flag, which does the measurement again first:"
    info "    ./scripts/rotate-and-verify.sh --close-window --yes"
    printf '\n'
    info "requiring a second flag for an irreversible operation is the whole"
    info "difference between a runbook and an accident."
    printf '\n'
    banner "MEASURED, NOT CLOSED — re-run with --yes"
    return 0
  fi

  log "\$ vault kv destroy -versions=$prev $VAULT_BECOME_PATH"
  if ! vault kv destroy -versions="$prev" "$VAULT_BECOME_PATH"; then
    fail "the destroy failed"
    info "your token needs update on secret/destroy/${VAULT_BECOME_KV}."
    info "ansible-policy deliberately does NOT have it — this is an operator action."
    die  "aborting"
  fi

  state="$(kv_version_destroyed "$VAULT_BECOME_PATH" "$prev")"
  if [[ "$state" == "true" ]]; then
    pass "v$prev is destroyed — the rotation window is CLOSED"
    info "the ciphertext is gone. vault kv undelete cannot bring a DESTROYED"
    info "version back; that only works on a soft delete."
    printf '\n'
    info "what this changes for the next rotation: until the next one runs, PLAY 1's"
    info "'Fetch the PREVIOUS version' task returns nothing, phase3_prev_password is"
    info "empty, and a host that misses the next rotation has no fallback at all."
    info "That is correct. It is also why the play's fail task names the out-of-band"
    info "recovery instead of printing a stack trace."
  else
    fail "v$prev still reports destroyed=$state after the destroy"
    info "check:  vault kv metadata get $VAULT_BECOME_PATH"
  fi
  printf '\n'
  return $RC
}

# ══════════════════════════════════════════════════════════════════
main_keys() {
  banner "Phase 4.2 — rotate the SSH keypair$( (( DRY_RUN )) && printf ' — DRY RUN')"
  printf '  repo : %s\n' "$REPO_ROOT"
  printf '  vault: %s\n' "$VAULT_ADDR"

  check_keys_preflight

  step "CHECK 1 — BEFORE"
  snapshot_before
  snapshot_keys_before
  print_keys_snapshot "$KB_FP_PRIV" "$KB_FP_PUB" "$KB_FP_HOST" "$KB_FP_STAMP" \
                      "$KB_V_PRIV" "$KB_V_PUB" "$KB_V_DB" "$KB_CID"
  pass "snapshot taken. Every value above is public by design."

  if (( DRY_RUN )); then
    step "DRY RUN — what this would do, in order"
    printf '    1  ./scripts/configure.sh --rotate\n'
    printf '         NEW secret/ssh/deploy v%s AND NEW secret/db/creds v%s. One call, both.\n' \
           "$(( ${KB_V_PRIV:-1} + 1 ))" "$(( ${KB_V_DB:-1} + 1 ))"
    printf '    2  ./scripts/configure-phase2.sh\n'
    printf '         rewrites secret/ssh/deploy-pub from the new private key.\n'
    printf '    3  make tf-plan  then  make tf-apply\n'
    printf '         REPLACES %s. env is ForceNew.\n' "$SSH_TARGET_CONTAINER"
    printf '    4  make tf-clean-leases\n'
    printf '         two walks, two leaked 1h database logins.\n'
    printf '    5  ssh-keygen -R "[%s]:%s" -f %s\n' \
           "$SSH_TARGET_ADDR" "$SSH_TARGET_PORT" "$LAB_KNOWN_HOSTS"
    printf '         ONLY if the container id actually changed.\n'
    printf '    6  one ansible-playbook run\n'
    printf '         python3, the become password, sudoers, the stamp — all of it.\n'
    printf '\n'
    printf '    NOT done here: closing the rotation window. That is\n'
    printf '    ./scripts/rotate-and-verify.sh --close-window, on purpose and on a\n'
    printf '    different day. See docs/phase4-rotation.md section 5.\n'
    printf '\n'
    banner "DRY RUN — nothing was changed"
    return 0
  fi

  rotate_keys

  step "CHECK 2 — AFTER"
  snapshot_after
  snapshot_keys_after
  print_keys_snapshot "$KA_FP_PRIV" "$KA_FP_PUB" "$KA_FP_HOST" "$KA_FP_STAMP" \
                      "$KA_V_PRIV" "$KA_V_PUB" "$KA_V_DB" "$KA_CID"

  # The key path runs prove_zero_touch as its SEVENTH check, not its
  # sixth. prove_stamp_is_fresh is CHECK 8 in both paths already.
  ZERO_TOUCH_HEADER="CHECK 7 — ZERO TOUCH: the rotation changed no file in this repository"
  prove_keys_changed
  prove_replacement_was_intended
  prove_db_creds_rode_along
  prove_become_survived_replacement
  prove_zero_touch
  prove_stamp_is_fresh

  printf '\n'
  hr
  if (( RC == 0 )); then
    banner "KEYPAIR ROTATED AND VERIFIED — now run: ./scripts/verify-phase4.sh"
  else
    banner "KEY ROTATION INCOMPLETE — see the FAIL lines above"
  fi
  return $RC
}
# ══════════════════════════════════════════════════════════════════
main() {
  banner "Phase 4.1 — rotate and verify   (secret/ansible/become$( (( DRY_RUN )) && printf ', DRY RUN'))"
  printf '  repo : %s\n' "$REPO_ROOT"
  printf '  vault: %s\n' "$VAULT_ADDR"

  check_preflight

  step "CHECK 1 — BEFORE"
  snapshot_before
  print_snapshot "$B_VERSION" "$B_DIGEST" "$B_SHADOW" "$B_PREV" "$B_STARTED" "$B_STAMP"
  pass "snapshot taken. The only two secret-derived values above are sha256"
  info "digests, computed and discarded inside one pipeline. Nothing was printed."

  if (( DRY_RUN )); then
    step "DRY RUN — what this would do, in order"
    printf '    1  ./scripts/configure-phase3.sh --rotate\n'
    printf '         writes v%s. v%s stays readable: the WINDOW opens.\n' \
           "$(( ${B_VERSION:-1} + 1 ))" "${B_VERSION:-1}"
    printf '    2  source ./scripts/ansible-approle-env.sh && ansible-playbook playbook.yml\n'
    printf '         PLAY 2 probes with v%s, falls back to v%s if this host has not\n' \
           "$(( ${B_VERSION:-1} + 1 ))" "${B_VERSION:-1}"
    printf '         caught up, installs the new hash, switches back and runs sudo -k.\n'
    printf '    3  CHECK 5-8: hash changed, host took it, repo untouched, no restart,\n'
    printf '         stamp fresh.\n'
    printf '\n'
    printf '    NOT done here, and not stubbed: the SSH keypair. See --keys, and\n'
    printf '    docs/phase4-rotation.md section 2.\n'
    printf '\n'
    banner "DRY RUN — nothing was changed"
    return 0
  fi

  rotate_become
  drive_ansible

  step "CHECK 4 — AFTER"
  snapshot_after
  print_snapshot "$A_VERSION" "$A_DIGEST" "$A_SHADOW" "$A_PREV" "$A_STARTED" "$A_STAMP"

  prove_it_changed
  prove_zero_touch
  prove_no_drift_during
  prove_stamp_is_fresh

  printf '\n'
  hr
  if (( RC == 0 )); then
    banner "ROTATED AND VERIFIED — now run: ./scripts/verify-phase4.sh"
  else
    banner "ROTATION INCOMPLETE — see the FAIL lines above"
  fi
  return $RC
}

# ==================================================================
# Dispatch. main() is 4.1's become path and is untouched. The flag parser
# above has already consumed every argument, so nothing is passed on.
# ==================================================================
case "$MODE" in
  keys)         main_keys ;;
  close-window) main_close_window ;;
  *)            main ;;
esac
