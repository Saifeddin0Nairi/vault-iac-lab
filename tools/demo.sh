#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# tools/demo.sh — the live demo: the pipeline of the report, in order.
#
#   ./tools/demo.sh start     after a restart of the PC: open Vault, log in,
#                             put the server back, then check everything
#   ./tools/demo.sh ready     only the check: is everything in place?
#   ./tools/demo.sh           the demo. Enter runs the next command.
#   ./tools/demo.sh 6         the same, from step 6
#   ./tools/demo.sh list      the steps, with the figures of the report
#   ./tools/demo.sh bonus     after the ten steps: an SSH key for five minutes
#
# Every command is a make target of this repository, or a plain git or
# docker command. Nothing is prepared only for the demo, and nothing needs
# the Internet once the lab has run on this machine.
#
# Three steps are refused, or fail, on purpose. That is what they show.
# ══════════════════════════════════════════════════════════════════
set -uo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
# Where tools/install-tools.sh puts vault, terraform and gitleaks. Not every shell looks there.
[[ ":$PATH:" == *":$HOME/.local/bin:"* ]] || export PATH="$HOME/.local/bin:$PATH"
ENV_FILE="$HOME/.vault-lab/env.sh"
CERT_HOST=vault-lab-cert-target   # the second server: "bonus" switches it on, and off again
WIDTH=$(( $(tput cols 2>/dev/null || echo 120) - 1 ))
OUT="$(mktemp)"
NOTE=""                       # the file of step 9, while it exists
clean_up() {
  rm -f "$OUT"
  [[ -z "$NOTE" ]] || { git restore --staged "$NOTE" 2>/dev/null; rm -f "$NOTE"; }
}
trap clean_up EXIT
trap 'exit 130' INT

B=$'\e[1m' DIM=$'\e[2m' GREEN=$'\e[1;32m' RED=$'\e[1;31m' CYAN=$'\e[1;36m' OFF=$'\e[0m'

STEPS=(
  "The lab: Vault, PostgreSQL and one server|Figures 3.2 and 4.2"
  "The problem: a password inside Terraform's state file|Figure 1.2, objective O2"
  "Terraform logs in to Vault, and leaves no secret behind|Figures 3.6 and 4.6"
  "Terraform asks for a key that is not its own|Table 3.1, test case TC-03"
  "Ansible reads the sudo password and the SSH key at run time|Figure 3.7"
  "A new password, the same code|Figure 3.9, objective O4"
  "A server that missed the rotation|Listing 4.5, test case TC-12"
  "Who read what, and who was refused|Listing 4.6, test case TC-15"
  "A secret cannot enter Git|Figure 3.3, commit gate"
  "The final gate: 60 checks, one command|Figure 4.8, test case TC-17"
)

# ── showing ───────────────────────────────────────────────────────
rule()  { printf '%s\n' "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"; }
title() {   # title <n>
  local text="${STEPS[$1 - 1]%%|*}" where="${STEPS[$1 - 1]##*|}"
  printf '\n\n%s' "$CYAN"; rule
  printf '  %s of %s   %s\n' "$1" "${#STEPS[@]}" "$text"
  rule; printf '%s  Report: %s%s\n' "$OFF$DIM" "$where" "$OFF"
}
pause() { [[ -n "${DEMO_AUTO:-}" ]] || read -r _ < /dev/tty; }

run() {     # run <command...>    Enter starts it. Keeps the output and the exit code.
  printf '\n  %s$ %s%s  ' "$B" "$*" "$OFF"; pause; printf '\n'
  "$@" 2>&1 | tee "$OUT"
  CODE=${PIPESTATUS[0]}
}
plain() { sed 's/\x1b\[[0-9;]*m//g' "$OUT"; }
fit()   { sed -E "s/^(.{$WIDTH}).*/\1/"; }
key() {     # key <pattern>       the lines that matter, once more
  printf '\n  %sWhat to look at%s\n' "$B" "$OFF"
  plain | grep -E -- "$1" | sed -E 's/^[[:space:]│]*/    /' | fit | awk '!seen[$0]++' | head -n "${2:-6}"
}
audit() {   # audit <n> [path]    the last n entries of the audit log, one per line
  printf '\n  %sWhat to look at%s\n    %-10s %-8s %-16s %-7s %s\n' "$B" "$OFF" "time (UTC)" answer policy request path
  plain | grep -E '^ *\{' | tail -n "$1" |
    jq -r --arg path "${2:-}" '[.time[11:19], if .error then "REFUSED" else "allowed" end,
      ([.policies[]? | select(. != "default")] | join(",")), .op // "read", .path // $path] | @tsv' |
    awk -F '\t' '{ printf "    %-10s %-8s %-16s %-7s %s\n", $1, $2, ($3 == "" ? "(no token)" : $3), $4, $5 }' | fit
}
good()    { printf '  %s✔ %s%s\n' "$GREEN" "$*" "$OFF"; }
wrong()   { printf '  %s✘ %s%s\n' "$RED" "$*" "$OFF"; }
missing() { wrong "expected, but not seen: $1"; }
# A green line needs a proof: the exit code, and words that the command printed.
# So a command that fails for another reason than the expected one is red.
says()    { plain | grep -E -- "$1" >/dev/null; }
worked()  { if (( CODE == 0 )) && says "$2"; then good "$1"; else missing "$1"; fi; }   # <text> <pattern>
refused() { if (( CODE != 0 )) && says "$2"; then good "$1"; else missing "$1"; fi; }   # <text> <pattern>

# ── the steps ─────────────────────────────────────────────────────
step1() {
  run make status
  key '^(Seal Type|Sealed|Total Shares|Threshold|Version|Storage Type)'
  worked "Vault is open. After a restart it takes three of the five key shares" '^Sealed +false'
  run docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Ports}}'
  local rows; rows="$(plain | grep '^vault' | grep -v "^$CERT_HOST ")"   # without the server of the bonus
  if [[ "$(grep -c ' 127\.0\.0\.1:' <<< "$rows")" == 3 && "$rows" != *0.0.0.0* && "$rows" != *"[::]"* ]]; then
    good "three containers, reachable from this machine only (127.0.0.1)"
  else missing "three containers, reachable from this machine only"; fi
}
step2() {
  run make tf-insecure
  key 'right there|"password":'
  worked "the usual way: the password is now in a file on the disk" 'right there'
  run make tf-insecure-clean
  worked "that file is gone again" '^shredded'
}
step3() {
  run make tf-plan
  key 'ephemeral\..*(Opening complete|Closing complete)|^Plan:|No changes'
  worked "Vault made a database login for this one run, and Terraform kept no copy" 'Closing complete'
  run make tf-apply
  key 'ephemeral\..*(Opening complete|Closing complete)|Apply complete'
  worked "the same for the apply, with a second login" 'Apply complete'
  run make tf-state
  worked "no password and no private key in the state file" '^clean'
  run docker exec vault-lab-postgres psql -U postgres -d appdb -c \
    "SELECT rolname, rolvaliduntil FROM pg_roles WHERE rolname LIKE 'v-approle%' ORDER BY 2 DESC LIMIT 2"
  worked "Vault created these two logins for the two commands above. They stop working after one hour" '^\(2 rows\)'
}
step4() {
  run make tf-deny
  key 'Code: 403|permission denied|^PASS'
  worked "Vault refuses: Terraform's policy does not contain this path" 'Code: 403'
}
step5() {
  run make ansible-run
  key 'approle logins|become password  :|private key      :|on disk       :|^vault-lab-ssh-target +: ok'
  worked "one login, two secrets, nothing left on this machine" 'on disk +: nothing'
}
step6() {
  run make rotate
  key 'the stored hash CHANGED|now holds the NEW hash|status --porcelain is EMPTY|^vault-lab-ssh-target +: ok'
  worked "Vault and the server moved to the new password" 'now holds the NEW hash'
  run git status --short --branch
  if [[ -z "$(git status --porcelain)" ]]; then good "not one file of the project changed"; else missing "no changed file"; fi
}
step7() {
  run make strand-demo
  key 'neither N nor N-1'
  worked "this server now has a password that Vault does not know" 'neither N nor N-1'
  run make ansible-run
  key 'accepts neither|^vault-lab-ssh-target +: ok' 3
  refused "the run stops and says how to recover. It does not guess." 'accepts neither'
  run make strand-recover
  key 'StartedAt moved|passwordless sudo is back'
  worked "a restart opens the server again, without the lost password" 'passwordless sudo is back'
  run make ansible-run
  key '^vault-lab-ssh-target +: ok'
  worked "the server is back on the current password" '^vault-lab-ssh-target .*failed=0'
}
step8() {
  local ask=./scripts/incident-response.sh   # "make incident" asks all eight questions
  run "$ask" --lines 250 reads secret/data/ansible/become
  audit 5 secret/data/ansible/become
  worked "who read the sudo password, and when. The log never holds the password itself" 'ansible-policy'
  run "$ask" --lines 250 denials
  audit 5
  worked "the refused requests are there too, with the one of step 4" 'secret/data/ssh/deploy'
}
step9() {
  local file=notes.txt
  if [[ ! -x .git/hooks/pre-commit || -n "$(git status --porcelain)" || -e "$file" ]]; then
    wrong "skipped: it needs the commit hooks (make hooks) and a clean working tree"; return
  fi
  NOTE="$file"
  # A made-up token, new each time, with the shape of a real one.
  printf 'vault_token = "hvs.%s"\n' "$(openssl rand -base64 120 | tr -dc 'A-Za-z0-9' | cut -c1-96)" > "$file"
  git add "$file"
  # Git wants a name before it asks the hooks. This commit never enters the history.
  git config user.email >/dev/null ||
    export GIT_AUTHOR_NAME=demo GIT_COMMITTER_NAME=demo GIT_AUTHOR_EMAIL=demo@localhost GIT_COMMITTER_EMAIL=demo@localhost
  run git commit -m "add my notes"
  key 'hardcoded secrets|leaks found|RuleID'
  refused "the commit is blocked before the token enters the history" 'leaks found'
  git restore --staged "$file" 2>/dev/null; rm -f "$file"; NOTE=""
}
step10() {
  run make verify-all
  key 'verify-phase[1-4]\.sh exited|[0-9]+ passed +[0-9]+ failed|EVERYTHING VERIFIED'
  worked "every phase verified again, the refusals included" 'EVERYTHING VERIFIED'
}

# ── after the ten steps ───────────────────────────────────────────
bonus() {
  local was; was="$(docker inspect -f '{{.State.Running}}' "$CERT_HOST" 2>/dev/null)"
  printf '\n\n%s' "$CYAN"; rule
  printf '  Bonus   An SSH key that lives for five minutes\n'
  rule; printf '%s  Not in the report: docs/bonus-ssh-certificates.md%s\n' "$OFF$DIM" "$OFF"
  run make cert-server
  key 'keys stored for users|trusted signer'
  worked "a second server. It stores no user key, and it trusts one signer: Vault" 'keys stored for users : 0'
  run make cert-run
  key '"(user|valid|number|stored keys|last login|private key) +:' 7
  worked "a new key for this run. Vault signed it, and the server knows only Vault" 'private key : gone'
  run make cert-check
  key '^  PASS' 8
  worked "eight checks, and five of them had to be refused" 'SSH CERTIFICATES VERIFIED'
  [[ "$was" == true ]] || docker stop "$CERT_HOST" >/dev/null 2>&1   # the ten steps show the three containers of the report
  printf '\n'
}

# ── before the demo ───────────────────────────────────────────────
server_ok() {   # the server holds Vault's current password, and sudo asks for it
  local state; state="$(./scripts/strand-demo.sh --status 2>&1)"
  [[ "$state" == *"INSIDE the window"* && "$state" =~ NOPASSWD\ rules\ for\ [a-z]+\ +0\  ]]
}
start() {
  local try
  make resume || return 1
  for try in 1 2 3; do   # a mistyped password is no reason to start again
    # shellcheck source=/dev/null
    ( source ./scripts/operator-env.sh ) && break    # asks for the operator's password
    (( try < 3 )) && continue
    wrong "three logins refused. After five wrong passwords Vault locks this login for 15 minutes"
    printf '      check Caps Lock and the keyboard layout before you start again\n'
    return 1
  done
  # shellcheck source=/dev/null
  source "$ENV_FILE"
  # A restart gives the server its factory sudo rule back. The normal run repairs it.
  server_ok || make ansible-run || { make strand-recover && make ansible-run; } || return 1
  ready
}
ready() {
  local bad=0 ttl
  ask() {   # ask <text> <how to fix it> <command...>
    local text="$1" fix="$2"; shift 2
    if "$@" >/dev/null 2>&1; then good "$text"; else wrong "$text"; printf '      %s\n' "$fix"; bad=1; fi
  }
  printf '\n  %sIs everything in place?%s\n\n' "$B" "$OFF"
  ask "Docker answers" "start Docker Desktop and wait for the green light" docker info
  ask "Vault is running and unsealed" "make resume" vault status
  ttl="$(vault token lookup -format=json 2>/dev/null | jq -r '.data.ttl // 0')"
  ask "the operator is logged in for at least one more hour (${ttl:-0} s left)" \
      "source ./scripts/operator-env.sh   (it asks for your password)" test "${ttl:-0}" -ge 3600
  ask "PostgreSQL is running" "make resume" docker exec vault-lab-postgres pg_isready -q
  ask "the server is running" "make tf-plan && make tf-apply && make ansible-run" \
      test "$(docker inspect -f '{{.State.Running}}' vault-lab-ssh-target 2>/dev/null)" = true
  ask "the server is on the current password" "make strand-recover && make ansible-run" server_ok
  ask "the commit hooks are installed" "make hooks" test -x .git/hooks/pre-commit
  ask "no file is changed" "git status   (it shows the files to undo)" test -z "$(git status --porcelain)"
  if (( bad )); then printf '\n  Fix the red lines from top to bottom, then ask again.\n\n'; return 1; fi
  printf '\n  Last thing, the gate. It has to say 60 passed.\n\n'
  make verify-all 2>&1 | tail -n 8
}

list() {
  local i
  for i in "${!STEPS[@]}"; do printf '  %2s  %-62s %s\n' "$((i + 1))" "${STEPS[$i]%%|*}" "${STEPS[$i]##*|}"; done
}

main() {
  if [[ "${1:-}" == list ]]; then list; return; fi
  if [[ ! -f "$ENV_FILE" ]]; then wrong "the lab is not installed on this machine: ./tools/lab.sh all"; return 1; fi
  # shellcheck source=/dev/null
  source "$ENV_FILE"
  case "${1:-}" in
    start) start; return ;;
    ready) ready; return ;;
    bonus) bonus; return ;;
  esac
  local first="${1:-1}" i
  if ! [[ "$first" =~ ^[0-9]+$ ]] || (( first < 1 || first > ${#STEPS[@]} )); then
    sed -n '/^#   \.\/tools/s/^#   //p' "${BASH_SOURCE[0]}"; return 1
  fi
  for (( i = first; i <= ${#STEPS[@]}; i++ )); do title "$i"; "step$i"; done
  printf '\n%s' "$CYAN"; rule; printf '  End of the demo. Thank you.\n'; rule; printf '%s\n' "$OFF"
}

main "$@"
