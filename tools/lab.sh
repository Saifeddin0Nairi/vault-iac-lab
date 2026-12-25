#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# tools/lab.sh — builds the lab from an empty machine, in the report's order.
#
#   ./tools/lab.sh checks      secret scan, commit hooks, static checks
#   ./tools/lab.sh week1       Vault: deploy, configure, three checks
#   ./tools/lab.sh week2       Terraform: AppRole login, one-hour database login
#   ./tools/lab.sh week3       Ansible: SSH key and sudo password at run time
#   ./tools/lab.sh week4.1     rotate the sudo password
#   ./tools/lab.sh week4.2     rotate the SSH key, close the window, strand a host
#   ./tools/lab.sh week4.3     named operator, root token revoked, final gate
#   ./tools/lab.sh all         everything above
#
#   ./tools/lab.sh oidc        bonus, after week1: GitHub Actions logs in with
#                              its own identity (only works in a GitHub job)
#   ./tools/lab.sh ssh-cert    bonus, after week1: Vault signs SSH keys, and a
#                              server trusts the signature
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

must_fail() {   # must_fail <name> <text> <command...>   must be refused, and say why
  local name="$1" text="$2"; shift 2
  run "$name" "$@"
  (( RC != 0 )) || stop "$name" "it succeeded, and it has to be refused"
  grep -Fq -- "$text" "$LOG" || stop "$name" "it failed, but the output does not say: $text"
  pass "$name" "$*" "refused, as designed"
}

gate() {    # gate <passed> <failed>                  make verify-all, with the exact count
  local want="$1 passed $2 failed 0 skipped" got
  run verify-all make verify-all
  got="$(grep -E '^ +[0-9]+ passed +[0-9]+ failed +[0-9]+ skipped' "$LOG" | tail -n 1 | tr -s ' ' || true)"
  got="${got# }"
  [[ "$got" == "$want" ]] || stop verify-all "expected '$want', got '${got:-no result}'"
  pass verify-all "make verify-all" "$got"
}

# ── no secret may reach the saved outputs ─────────────────────────
# Every secret value that is alive now, one per line. It goes from this
# function into grep through a pipe, never into a file or an argument.
live_secrets() {
  jq -r '.root_token, .unseal_keys_b64[], .unseal_keys_hex[]' "$LAB_HOME/init.json"
  printf '%s\n' "$VAULT_TOKEN"
  vault kv get -field=password secret/db/creds; printf '\n'
  vault kv get -field=private_key secret/ssh/deploy; printf '\n'
  sed -n 's/^POSTGRES_PASSWORD=//p' vault/.env
  if vault kv get secret/ansible/become >/dev/null 2>&1; then
    vault kv get -field=password secret/ansible/become; printf '\n'
  fi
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
  step terraform-init make tf-init
  step lock-files     git diff --exit-code --stat -- '*.terraform.lock.hcl'
  step ansible-deps   make ansible-deps
  step commit-hooks   make hooks
  step verify-static  make verify-static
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

week2() {
  stage week2 "Week 2: Terraform logs in to Vault"
  load_env
  step configure-phase2 make configure2
  step terraform-init   make tf-init
  says deny-demo        "PASS" make tf-deny     # Terraform asks for Ansible's private key
  says insecure-demo    "it is right there" make tf-insecure   # the usual way: password in the state file
  step insecure-clean   make tf-insecure-clean
  step terraform-plan   make tf-plan
  says plan-file        "vault_secret_id is not in the plan file" make tf-plan-check
  step terraform-apply  make tf-apply
  says state-file       "clean" make tf-state
  says database-logins  "leftover database logins: 0" make tf-clean-leases
  says verify-phase2    "PHASE 2 VERIFIED" make verify2
  no_leak
}

week3() {
  stage week3 "Week 3: Ansible reads its secrets from Vault"
  load_env
  step configure-phase3 make configure3
  step ansible-deps     make ansible-deps
  step ansible-run      make ansible-run
  step ansible-lookup   make ansible-lookup     # the same read with the lookup plugin
  says ansible-deny     "PASS" make ansible-deny   # Terraform's identity asks for the sudo password
  step new-password     ./scripts/configure-phase3.sh --rotate
  step ansible-again    make ansible-run        # same playbook, new password
  says verify-phase3    "PHASE 3 VERIFIED" make verify3
  no_leak
}

unchanged() {   # a rotation may not change one tracked file
  step code-unchanged git diff --exit-code --stat HEAD
}

week4.1() {
  stage week4.1 "Week 4.1: a new sudo password, the same code"
  load_env
  step rotate-plan   make rotate-plan
  step rotate        make rotate
  unchanged
  no_leak
}

week4.2() {
  stage week4.2 "Week 4.2: a new SSH key, and a host left behind"
  load_env
  step rotate-keys-plan make rotate-keys-plan
  step rotate-keys      make rotate-keys        # replaces the SSH host
  unchanged
  step close-window     make close-window       # measures, destroys nothing
  step close-window-yes make close-window-yes   # destroys the old password version
  step strand-demo      make strand-demo        # breaks the host on purpose
  must_fail ansible-stranded "Neither password opens sudo" make ansible-run
  step strand-recover   make strand-recover
  step ansible-run      make ansible-run
  step rotate-again     make rotate
  no_leak
}

week4.3() {
  # The operator's password is typed at a hidden prompt and never stored. No
  # one can type on GitHub's machine, so there the stage runs inside a small
  # terminal that answers with a random password kept in memory.
  if [[ -n "${GITHUB_ACTIONS:-}" && -z "${OPERATOR_TTY:-}" ]]; then
    OPERATOR_TTY=1 python3 tools/operator-tty.py ./tools/lab.sh week4.3
    return
  fi
  stage week4.3 "Week 4.3: a named operator, and no more root token"
  load_env
  step configure-operator   make configure-operator
  step operator-audit-probe make operator-audit-probe
  operator_login
  step operator-probe       make operator-probe

  # The whole lab once more, this time without the root token.
  step as-operator-configure        make configure
  step as-operator-configure-phase2 make configure2
  step as-operator-configure-phase3 make configure3
  step as-operator-rotate-keys-plan make rotate-keys-plan
  step as-operator-close-window     make close-window
  step as-operator-rotate           make rotate
  gate 59 1                        # one check stays red until root is revoked

  step back-to-root    make resume
  load_env
  step revoke-root     make revoke-root         # measures, revokes nothing
  step revoke-root-yes make revoke-root-yes
  operator_login
  step verify-phase4   make verify4
  step resume          make resume              # Vault still opens without root
  operator_login
  must_fail audit-list "permission denied" vault audit list
  step incident        make incident
  step version-probe   ./scripts/incident-response.sh kv-version-probe
  unchanged
  gate 60 0
  no_leak
}

oidc() {
  stage oidc "Bonus: GitHub Actions logs in to Vault, no secret stored"
  load_env
  step configure-github     ./scripts/configure-github-oidc.sh
  says verify-github        "GITHUB LOGIN VERIFIED" ./scripts/verify-github-oidc.sh
  no_leak
}

ssh-cert() {
  stage ssh-cert "Bonus: SSH certificates signed by Vault"
  load_env
  step ansible-deps    make ansible-deps
  step cert-ca         make cert-ca
  step cert-ca-again   make cert-ca          # nothing may change the second time
  step cert-server     make cert-server
  says cert-run        "Vault token : revoked" make cert-run
  says cert-run-again  "Vault token : revoked" make cert-run    # another key, the same code
  says cert-check      "SSH CERTIFICATES VERIFIED" make cert-check
  unchanged
  no_leak
}

operator_login() {
  step operator-login bash -c 'source ./scripts/operator-env.sh'
  load_env
}

case "${1:-}" in
  checks) checks ;;
  week1) week1 ;;
  week2) week2 ;;
  week3) week3 ;;
  week4.1) week4.1 ;;
  week4.2) week4.2 ;;
  week4.3) week4.3 ;;
  oidc) oidc ;;
  ssh-cert) ssh-cert ;;
  all) checks; week1; week2; week3; week4.1; week4.2; week4.3 ;;
  *) sed -n '/^#   \.\/tools/s/^#   //p' "${BASH_SOURCE[0]}"; exit 1 ;;
esac
