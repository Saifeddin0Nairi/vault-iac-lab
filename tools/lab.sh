#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# tools/lab.sh — builds the lab from an empty machine, in the report's order.
#
#   ./tools/lab.sh checks      secret scan, commit hooks, static checks
#   ./tools/lab.sh week1       Vault: deploy, configure, three checks
#   ./tools/lab.sh all         everything above
#
# GitHub Actions runs it after every push. Each step is a make target or a
# script of this repository. This file adds three things only: the order,
# a stop at the first failure, and a saved copy of every output.
#
# A step that Vault must REFUSE goes through must_fail. If it succeeds, the
# run is red: an access control that stopped working is a failure too.
#
# Outputs go to $EVIDENCE_DIR, outside the repository, because the rotation
# scripts refuse to start when the working tree has changes.
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
LAB_HOME="$HOME/.vault-lab"
EVIDENCE_DIR="${EVIDENCE_DIR:-/tmp/vault-iac-lab-evidence}"
mkdir -p "$EVIDENCE_DIR"

STAGE="" N=0 LOG="" RC=0 TOOK=0

# ── running and recording ─────────────────────────────────────────
summary() { [[ -z "${GITHUB_STEP_SUMMARY:-}" ]] || printf '%s\n' "$*" >> "$GITHUB_STEP_SUMMARY"; }

stage() {   # stage <id> <title>
  STAGE="$1"; N=0
  printf '\n══ %s ══\n' "$2"
  summary "" "### $2" "" "| Step | Command | Result | Time |" "|---|---|---|---|"
}

load_env() {
  # shellcheck source=/dev/null
  source "$LAB_HOME/env.sh"
}

run() {     # run <name> <command...>    keeps the output, sets RC, TOOK and LOG
  local name="$1" start=$SECONDS; shift
  N=$((N + 1)); RC=0
  LOG="$EVIDENCE_DIR/$STAGE-$(printf '%02d' "$N")-$name.log"
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then printf '::group::%s: %s\n' "$name" "$*"
  else printf '\n── %s: %s\n' "$name" "$*"; fi
  "$@" 2>&1 | tee "$LOG" || RC=$?
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then printf '::endgroup::\n'; fi
  TOOK=$((SECONDS - start))
}

pass() {    # pass <name> <command> <result>
  printf '  PASS  %-24s %s  (%s s)\n' "$1" "$3" "$TOOK"
  summary "| $1 | \`$2\` | ✅ $3 | $TOOK s |"
}

stop() {    # stop <name> <reason>
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then printf '::error title=%s %s::%s\n' "$STAGE" "$1" "$2"; fi
  printf '  FAIL  %-24s %s\n        full output: %s\n' "$1" "$2" "$LOG" >&2
  summary "| $1 | | ❌ $2 | $TOOK s |"
  exit 1
}

step() {    # step <name> <command...>                must succeed
  run "$@"
  (( RC == 0 )) || stop "$1" "exit code $RC"
  pass "$1" "${*:2}" "passed"
}

says() {    # says <name> <text> <command...>         must succeed and print <text>
  local name="$1" text="$2"; shift 2
  run "$name" "$@"
  (( RC == 0 )) || stop "$name" "exit code $RC"
  grep -Fq -- "$text" "$LOG" || stop "$name" "the output does not say: $text"
  pass "$name" "$*" "$text"
}

# ── no secret may reach the saved outputs ─────────────────────────
# Every secret value that is alive now, one per line. It goes from this
# function into grep through a pipe, never into a file or an argument.
live_secrets() {
  jq -r '.root_token, .unseal_keys_b64[], .unseal_keys_hex[]' "$LAB_HOME/init.json"
  printf '%s\n' "$VAULT_TOKEN"
  vault kv get -field=password secret/db/creds; printf '\n'
  vault kv get -field=private_key secret/ssh/deploy; printf '\n'
}

no_leak() {   # compares every saved output with the live secret values
  local secrets hits count
  # BEGIN/END lines are the same in every key, so they prove nothing.
  secrets="$(live_secrets | grep -v -e '-----' | awk 'length >= 16' | sort -u)"
  count="$(printf '%s\n' "$secrets" | wc -l)"
  (( count >= 12 )) || { LOG="-"; stop evidence-check "could not read the live secrets to compare with"; }
  hits="$(printf '%s\n' "$secrets" | grep -rlF -f - "$EVIDENCE_DIR" || true)"
  [[ -z "$hits" ]] || { LOG="$hits"; stop evidence-check "a live secret is in a saved output"; }
  TOOK=0; pass evidence-check "compare with $count live secret values" "no secret in any saved output"
}

# ── the stages ────────────────────────────────────────────────────
checks() {
  stage checks "Code checks"
  says secret-scan "no leaks found" make scan
  step commit-hooks   make hooks
}

week1() {
  stage week1 "Week 1: Vault, access policies and AppRole"
  says bootstrap       "unsealed" ./scripts/bootstrap.sh --auto-unseal
  load_env
  step configure       make configure
  step configure-again make configure          # nothing may change the second time
  says verify-phase1   "PHASE 1 VERIFIED" make verify
  no_leak
}

case "${1:-}" in
  checks) checks ;;
  week1) week1 ;;
  all) checks; week1 ;;
  *) sed -n '/^#   \.\/tools/s/^#   //p' "${BASH_SOURCE[0]}"; exit 1 ;;
esac
