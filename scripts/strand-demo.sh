#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/strand-demo.sh — put a host OUTSIDE the rotation window,
#                          on purpose, and get it back.            4.2
#
#   ./scripts/strand-demo.sh --status     measure. Changes nothing.
#   ./scripts/strand-demo.sh --strand     strand the target host.
#   ./scripts/strand-demo.sh --recover    break-glass, out of band.
#   ./scripts/strand-demo.sh --help
#
# THE FAILURE THIS PRODUCES IS THE DELIVERABLE, NOT A DEFECT.
#
#   Phase 3 gave the lab a rotation WINDOW: PLAY 1 fetches version N and
#   N-1, PLAY 2 probes with N and falls back to N-1 for exactly one run.
#   A window is only worth building if you can show what happens on the
#   other side of it, so this script manufactures that host.
#
#   It overwrites the deploy account's password inside the container with
#   a random value that is neither N nor N-1 — a value nobody holds, not
#   even this script: it is generated INSIDE the container by the
#   container's own shell and is never returned, so it never reaches this
#   machine's argv (threat-model row 4), environment (row 5) or shell
#   history (row 3).
#
#   That is exactly the state a real host reaches when it misses a
#   rotation and then misses the next one: sudo demands a password, and
#   the password it demands is one Vault no longer remembers.
#
# WHAT THE PLAY THEN DOES, AND WHY IT IS CORRECT
#
#   PLAY 2 probes with N            -> fails, ignored
#   PLAY 2 falls back to N-1        -> fails, ignored
#   PLAY 2's fail task fires        -> the play STOPS and names the fix
#
#   No automation in this lab can rescue that host, because every path
#   Ansible has to it is gated on a secret the host no longer accepts.
#   That is not a gap in the design. It is the design being honest:
#
#     KEEPING ONE AUTHENTICATION PATH THAT DOES NOT DEPEND ON THE SECRET
#     BEING ROTATED IS NOT A LAB SHORTCUT — IT IS THE DESIGN.
#
#   In this lab that path is `docker restart`, because the image's init
#   script re-appends NOPASSWD on every start. In production it is the
#   console, the hypervisor, the BMC, or hands.
#
# THIS SCRIPT IS NEVER RUN BY verify-all.sh. It breaks the lab on
# purpose and it is reversible on purpose. `--recover` puts it back.
#
# Requires: source ~/.vault-lab/env.sh
# ══════════════════════════════════════════════════════════════════
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

RC=0
MODE=""

pass() { printf '%s  PASS%s  %s\n' "$C_OK"  "$C_RESET" "$*"; }
fail() { printf '%s  FAIL%s  %s\n' "$C_ERR" "$C_RESET" "$*"; RC=1; }
info() { printf '    %s\n' "$*"; }
step() { printf '\n'; hr; printf '  %s\n' "$*"; hr; }

usage() {
  cat <<'USAGE'
strand-demo.sh — a host outside the rotation window, and the way back.

  --status     measure the target against Vault. Changes nothing.
  --strand     overwrite the deploy password inside the container with a
               random value nobody holds. The next play MUST fail.
  --recover    break-glass: docker restart, which re-opens passwordless
               sudo. Prints the one command that finishes the recovery.
  --help

There is no default action. Breaking the lab is never the default.
Requires an authenticated session:  source ~/.vault-lab/env.sh
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --status)  MODE="status";  shift ;;
    --strand)  MODE="strand";  shift ;;
    --recover) MODE="recover"; shift ;;
    -h|--help) usage; exit 0 ;;
    *)         die "unknown argument: $1  (try --help)" ;;
  esac
done

[[ -n "$MODE" ]] || { usage; exit 1; }

# ══════════════════════════════════════════════════════════════════
# shared preflight
# ══════════════════════════════════════════════════════════════════
preflight() {
  require_cmd vault jq docker
  require_token
  require_docker

  seal_status_json >/dev/null 2>&1 \
    || die "no Vault API at $VAULT_ADDR — start it: ./scripts/bootstrap.sh --auto-unseal"
  vault_sealed \
    && die "Vault is SEALED — unseal it: ./scripts/bootstrap.sh --auto-unseal && source $ENV_FILE"

  ssh_target_running \
    || die "container $SSH_TARGET_CONTAINER is not running — Terraform owns it: make tf-plan && make tf-apply"
  return 0
}

# How many NOPASSWD rules the deploy account still has. A stranded host
# with passwordless sudo is not stranded at all: sudo never asks, so the
# password it would have asked for is irrelevant and the play walks
# straight through. The demonstration is only real once Phase 3 has
# hardened /etc/sudoers.
nopasswd_count() {
  # `grep -c` prints 0 and EXITS 1 when there are no matches. Under
  # `set -o pipefail` that fails the whole pipeline on a perfectly good
  # answer, and the `|| printf 0` this used to end with then APPENDED a
  # second zero to output grep had already produced - so a correctly
  # hardened host reported "0\n0", which is not "0", and --strand
  # refused to run on the exact state it exists to detect.
  #
  # `|| true` would have been safe: it writes nothing. `|| printf` was
  # not, because grep had already written. Assign first, then validate
  # the VALUE - never the exit status of a pipeline whose commands use
  # exit codes to mean "found nothing".
  local n
  n="$(target_exec sh -c "grep -c '^${SSH_TARGET_USER}[[:space:]].*NOPASSWD' /etc/sudoers" 2>/dev/null | tr -d '\r\n')"
  [[ "$n" =~ ^[0-9]+$ ]] || n=0
  printf '%s' "$n"
}

# ══════════════════════════════════════════════════════════════════
# --status : measure, print, change nothing
# ══════════════════════════════════════════════════════════════════
show_status() {
  step "the target, measured against Vault"

  local v prev destroyed vhash shadow vd sd np stamped started

  v="$(kv_version "$VAULT_BECOME_PATH")"
  info "$(printf '%-34s %s' "$VAULT_BECOME_PATH version" "${v:-<unreadable>}")"

  if [[ -n "$v" ]] && (( v >= 2 )); then
    prev=$(( v - 1 ))
    destroyed="$(kv_version_destroyed "$VAULT_BECOME_PATH" "$prev")"
    case "$destroyed" in
      false)  info "$(printf '%-34s %s' "previous version v${prev}" "readable — the window is OPEN")" ;;
      true)   info "$(printf '%-34s %s' "previous version v${prev}" "destroyed — the window is CLOSED")" ;;
      absent) info "$(printf '%-34s %s' "previous version v${prev}" "not in the history")" ;;
      *)      info "$(printf '%-34s %s' "previous version v${prev}" "${destroyed}")" ;;
    esac
  fi

  # Digests only. Neither of these two values is ever printed.
  vhash="$(vault kv get -field=password_hash "$VAULT_BECOME_PATH" 2>/dev/null | tr -d '\n')"
  shadow="$(target_shadow_field)"
  vd="$(printf '%s' "$vhash"  | digest16)"
  sd="$(printf '%s' "$shadow" | digest16)"
  vhash=""; shadow=""
  info "$(printf '%-34s %s' "vault password_hash sha256[0:16]" "$vd")"
  info "$(printf '%-34s %s' "target /etc/shadow  sha256[0:16]" "$sd")"

  np="$(nopasswd_count)"
  info "$(printf '%-34s %s' "NOPASSWD rules for ${SSH_TARGET_USER}" "$np   (0 == sudo asks, which is what makes a strand bite)")"

  stamped="$(target_stamp_configured_at)"
  started="$(target_started_at)"
  info "$(printf '%-34s %s' "stamp configured_at" "${stamped:-<absent>}")"
  info "$(printf '%-34s %s' "container StartedAt" "${started:-<unknown>}")"
  printf '\n'

  if [[ "$vd" == "$sd" ]]; then
    pass "the host holds exactly the hash Vault holds — it is INSIDE the window"
    info "to strand it on purpose:  ./scripts/strand-demo.sh --strand"
  elif [[ "$np" != "0" ]]; then
    warn "the host does NOT hold the current hash, and sudo is still passwordless."
    info "That is the post-restart factory state, not a strand. Fix it first:"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
  else
    warn "the host does NOT hold the current hash and sudo DOES demand a password."
    info "This host is stranded, or one rotation behind. The window decides which:"
    info "    ./scripts/strand-demo.sh --recover      break-glass, out of band"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
  fi
  printf '\n'
}

# ══════════════════════════════════════════════════════════════════
# --strand
# ══════════════════════════════════════════════════════════════════
do_strand() {
  step "STRANDING $SSH_TARGET_CONTAINER — this is deliberate and reversible"

  local np before after
  np="$(nopasswd_count)"
  if [[ "$np" != "0" ]]; then
    fail "sudo on this host is still passwordless ($np NOPASSWD rule(s) for ${SSH_TARGET_USER})."
    info "A stranded host with passwordless sudo is not stranded: sudo never asks,"
    info "so the play would walk straight through and prove nothing. Harden it first:"
    info "    source ./scripts/ansible-approle-env.sh && make ansible-run"
    die  "aborting — nothing was changed"
  fi
  pass "sudo demands a password on this host — a strand will actually bite"

  before="$(target_shadow_field | digest16)"
  info "before  /etc/shadow sha256[0:16] : $before"

  # The value is generated INSIDE the container and never returned. It is
  # not in this script's memory, not in argv, not in the environment and
  # not in ~/.bash_history. Nobody holds it — which is the entire point.
  # The single quotes are deliberate: $P must be expanded by the shell
  # INSIDE the container, never by this one. The username is passed as a
  # positional argument for the same reason.
  # shellcheck disable=SC2016
  if ! target_exec sh -c 'P=$(head -c 18 /dev/urandom | base64 | tr -d "\n=+/"); printf "%s:%s\n" "$1" "$P" | chpasswd; P=""' sh "$SSH_TARGET_USER" >/dev/null 2>&1; then
    fail "could not rewrite the password inside the container"
    info "look:  docker exec $SSH_TARGET_CONTAINER sh -c 'command -v chpasswd'"
    die  "aborting"
  fi

  after="$(target_shadow_field | digest16)"
  info "after   /etc/shadow sha256[0:16] : $after"

  if [[ "$before" == "$after" ]]; then
    fail "the shadow field did not change — chpasswd did not take"
    die  "aborting"
  fi
  pass "the deploy account now holds a password that is neither N nor N-1"
  info "and that this machine never saw. Vault cannot produce it, because"
  info "Vault never issued it."

  printf '\n'
  hr; printf '  NOW RUN THE PLAY. IT MUST FAIL. THAT FAILURE IS THE DELIVERABLE.\n'; hr
  printf '\n'
  printf '      source ./scripts/ansible-approle-env.sh && make ansible-run\n'
  printf '\n'
  info "expect, in PLAY 2, in this order:"
  info "    Does the CURRENT password open sudo on this host   -> fatal, ...ignoring"
  info "    Fall back to the PREVIOUS password                 -> ok  (set_fact only)"
  info "    Does the PREVIOUS password open sudo               -> fatal, ...ignoring"
  info "    Neither password opens sudo - say exactly how to recover  -> FAILED"
  printf '\n'
  info "then get it back — out of band, which is the only way left:"
  info "    ./scripts/strand-demo.sh --recover"
  printf '\n'
}

# ══════════════════════════════════════════════════════════════════
# --recover : the break-glass half, and ONLY that half
# ══════════════════════════════════════════════════════════════════
# This deliberately stops short of re-running the play. The two halves
# are different kinds of thing and collapsing them into one command
# hides the lesson: break-glass is OUT OF BAND and does not use the
# rotated credential; automation resumes only after it has worked.
do_recover() {
  step "BREAK-GLASS — the path that does not depend on the rotated secret"

  info "docker restart runs the image's init script, which on EVERY start:"
  info "  - re-appends '${SSH_TARGET_USER} ALL=(ALL) NOPASSWD: ALL' to /etc/sudoers"
  info "  - overwrites the ${SSH_TARGET_USER} password with a random 8-char value"
  info "Both of those undo Phase 3. The first one is what gets you back in."
  printf '\n'

  local before_started after_started np
  before_started="$(target_started_at)"
  info "StartedAt before : ${before_started:-<unknown>}"

  log "\$ docker restart $SSH_TARGET_CONTAINER"
  if ! docker restart "$SSH_TARGET_CONTAINER" >/dev/null 2>&1; then
    fail "docker restart failed"
    die  "aborting — check: docker ps -a --filter name=$SSH_TARGET_CONTAINER"
  fi

  # sshd and the init script need a moment. Poll rather than guess.
  local i
  for (( i = 1; i <= 20; i++ )); do
    sleep 1
    [[ "$(nopasswd_count)" != "0" ]] && break
  done

  after_started="$(target_started_at)"
  info "StartedAt after  : ${after_started:-<unknown>}"

  if [[ -n "$after_started" && "$before_started" != "$after_started" ]]; then
    pass "the container started again — StartedAt moved"
  else
    fail "StartedAt did not move. Did the restart actually happen?"
  fi

  np="$(nopasswd_count)"
  info "NOPASSWD rules for ${SSH_TARGET_USER} : $np"
  if [[ "$np" != "0" ]]; then
    pass "passwordless sudo is back — the host is reachable again"
  else
    fail "sudo still demands a password after the restart"
    info "this image did not re-append NOPASSWD. Look:"
    info "    docker exec $SSH_TARGET_CONTAINER cat /etc/sudoers"
    info "In production this is the point where you stop scripting and use the console."
  fi

  printf '\n'
  hr; printf '  RECOVERED HALFWAY. FINISH IT:\n'; hr
  printf '\n'
  printf '      source ./scripts/ansible-approle-env.sh && make ansible-run\n'
  printf '\n'
  info "that run reinstalls python3, sets the CURRENT become password from Vault,"
  info "re-hardens /etc/sudoers and rewrites /etc/vault-lab-phase3.stamp."
  info "Until it does, verify-phase4.sh CHECK 1 and CHECK 2 both FAIL, correctly:"
  info "the host is on a password Vault did not issue, and the stamp now predates"
  info "this container's start. Then:"
  info "    make verify4     and     make verify-all"
  printf '\n'
}

# ══════════════════════════════════════════════════════════════════
main() {
  banner "Phase 4.2 — the rotation window, from the outside  (--$MODE)"
  printf '  repo : %s\n' "$REPO_ROOT"
  printf '  vault: %s\n' "$VAULT_ADDR"
  printf '  host : %s\n' "$SSH_TARGET_CONTAINER"

  preflight

  case "$MODE" in
    status)  show_status ;;
    strand)  do_strand   ;;
    recover) do_recover  ;;
  esac

  if (( RC == 0 )); then
    banner "done — ./scripts/strand-demo.sh --status to measure again"
  else
    banner "see the FAIL lines above"
  fi
  return $RC
}

main "$@"
