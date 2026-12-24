#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/rotate-and-verify.sh — ONE command, one rotation, proven.
#
#   PHASE 4.1 SCOPE: secret/ansible/become ONLY.
#   The SSH keypair is 4.2 and is NOT silently stubbed here — see the
#   EXTENSION POINT block below, and `--keys`, which refuses out loud.
#
#   ./scripts/rotate-and-verify.sh               rotate the become password
#   ./scripts/rotate-and-verify.sh --dry-run     print the plan and BEFORE. No change.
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
  --keys           NOT IMPLEMENTED. Refuses, and says why. Phase 4.2.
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
      # ══ EXTENSION POINT — PHASE 4.2: the SSH keypair ══════════════
      #
      # This flag exists so that `--keys` fails with an explanation
      # instead of "unknown argument", and so the sequence 4.2 has to
      # implement is written down where the person reaching for it will
      # read it. It is NOT a stub that quietly does nothing.
      #
      # What 4.2 must do, in this order:
      #
      #   1. ./scripts/configure.sh --rotate
      #        writes a NEW version of secret/db/creds AND
      #        secret/ssh/deploy. There is no flag to separate them.
      #   2. ./scripts/configure-phase2.sh
      #        step 5 rewrites secret/ssh/deploy-pub from ssh/deploy.
      #        Until it runs, Vault holds a private key from version N and
      #        a public key from N-1 and nothing says so.
      #   3. make tf-plan && make tf-apply
      #        PUBLIC_KEY is an element of docker_container.env, and env
      #        is ForceNew on kreuzwerker/docker. This REPLACES the
      #        container: /config and therefore the SSH HOST KEYS, the
      #        installed python3, the hardened sudoers and the deploy
      #        password all go with it.
      #   4. make tf-clean-leases
      #        the plan and the apply each leak one 1h database login.
      #   5. ssh-keygen -R "[127.0.0.1]:2222" -f ~/.vault-lab/known_hosts
      #        the replacement generated new host keys, and accept-new
      #        correctly REFUSES a changed one.
      #   6. one ansible-playbook run: reinstall python3, set the become
      #        password, re-harden sudoers.
      #
      # And the order across both halves: KEYS FIRST, BECOME SECOND.
      # Replacing the container resets /etc/shadow to a random value
      # nobody holds, so a become rotation done first is thrown away.
      #
      # Until that exists, this script will not pretend otherwise.
      warn "--keys is Phase 4.2 and is not implemented in this script yet."
      warn "It is not stubbed either: rotating secret/ssh/deploy without pushing"
      warn "the new PUBLIC half to the host strands Ansible at SSH AUTH, before"
      warn "sudo is even reached — and the window in playbook.yml covers the"
      warn "password, not the key."
      printf '\n  The sequence 4.2 will implement is written out in full in the\n'
      printf '  EXTENSION POINT comment in this file:\n\n'
      printf '      sed -n "/EXTENSION POINT/,/^      warn /p" %s\n\n' "$0"
      die "refusing to rotate a key it cannot deliver"
      ;;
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
  step "STEP 3 — one Ansible run delivers it to the host"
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
  step "CHECK 6 — ZERO TOUCH: the rotation changed no file in this repository"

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

main "$@"
