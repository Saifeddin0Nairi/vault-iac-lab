#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/verify-phase3.sh
#
# Six checks. CHECK 2 MUST FAIL — that failure is the deliverable.
#
#   CHECK 1  ansible   AppRole reads secret/ansible/become   -> allowed
#   CHECK 2  terraform AppRole reads secret/ansible/become   -> 403
#   CHECK 3  the deploy user's /etc/shadow hash IS the hash Vault holds
#   CHECK 4  sudo on the target REFUSES to run without a password
#   CHECK 5  the private key authenticates from an agent, and exists
#            nowhere on this disk
#   CHECK 6  no Ansible artefact on the controller holds the secret
#
# Exit 0 only if all six behave as specified.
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

ANS_TOKEN=""
TF_TOKEN=""
V3_AGENT_PID=""
V3_TMP=""

login_as() {
  local role="$1" role_id secret_id
  role_id="$(vault read -field=role_id "auth/approle/role/${role}/role-id")"          || return 1
  secret_id="$(vault write -f -field=secret_id "auth/approle/role/${role}/secret-id")" || return 1
  vault write -field=token auth/approle/login role_id="$role_id" secret_id="$secret_id"
}

cleanup() {
  [[ -n "$V3_AGENT_PID" ]] && SSH_AGENT_PID="$V3_AGENT_PID" ssh-agent -k >/dev/null 2>&1
  [[ -n "$ANS_TOKEN" ]] && VAULT_TOKEN="$ANS_TOKEN" vault token revoke -self >/dev/null 2>&1
  [[ -n "$TF_TOKEN"  ]] && VAULT_TOKEN="$TF_TOKEN"  vault token revoke -self >/dev/null 2>&1
  [[ -n "$V3_TMP" && -f "$V3_TMP" ]] && { shred -u "$V3_TMP" 2>/dev/null || rm -f "$V3_TMP"; }
  return 0
}
trap cleanup EXIT

# The become password, held in ONE shell variable for the life of this
# script. Never printed, never written, never passed as an argument.
BECOME_PW=""
BECOME_HASH=""
BECOME_USER=""

# ── CHECK 1 ───────────────────────────────────────────────────────
check_ansible_can_read() {
  hr; printf '  CHECK 1 — ansible reads its own become password\n'; hr

  local out
  if ! out="$(VAULT_TOKEN="$ANS_TOKEN" vault kv get -format=json "$VAULT_BECOME_PATH" 2>&1)"; then
    printf '%s\n' "$out" | sed 's/^/    /'
    fail "ansible could NOT read $VAULT_BECOME_PATH — run ./scripts/configure-phase3.sh"
    return
  fi

  BECOME_PW="$(printf '%s' "$out"   | jq -r '.data.data.password       // empty')"
  BECOME_HASH="$(printf '%s' "$out" | jq -r '.data.data.password_hash  // empty')"
  BECOME_USER="$(printf '%s' "$out" | jq -r '.data.data.username       // empty')"
  out=""

  info "username      : ${BECOME_USER:-<missing>}"
  info "password      : ${#BECOME_PW} chars, read OK, deliberately not printed"
  info "password_hash : ${BECOME_HASH:0:3}...  (algorithm prefix only)"
  info "version       : $(VAULT_TOKEN="$ANS_TOKEN" vault kv get -format=json "$VAULT_BECOME_PATH" 2>/dev/null | jq -r '.data.metadata.version')"

  if [[ -z "$BECOME_PW" || -z "$BECOME_HASH" || -z "$BECOME_USER" ]]; then
    fail "$VAULT_BECOME_PATH is missing one of username/password/password_hash"
    return
  fi
  # SC2016 is deliberate: '$6$' is the literal sha512-crypt marker, not a var.
  # shellcheck disable=SC2016
  if [[ "$BECOME_HASH" != '$6$'* ]]; then
    fail "password_hash is not sha512-crypt (expected a \$6\$ prefix) — ./scripts/configure-phase3.sh --rotate"
    return
  fi
  if [[ "$BECOME_USER" != "$SSH_TARGET_USER" ]]; then
    fail "username in Vault is '$BECOME_USER' but the target account is '$SSH_TARGET_USER'"
    return
  fi
  pass "ansible can read $VAULT_BECOME_PATH and the record is well formed"
  printf '\n'
}

# ── CHECK 2 — MUST FAIL ───────────────────────────────────────────
check_terraform_denied() {
  hr; printf '  CHECK 2 — terraform reads the BECOME PASSWORD  (MUST FAIL)\n'; hr

  local out code
  out="$(VAULT_TOKEN="$TF_TOKEN" vault kv get "$VAULT_BECOME_PATH" 2>&1)"; code=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  info "exit code: $code"

  if (( code == 0 )); then
    fail "LEAST PRIVILEGE IS BROKEN — the terraform token READ the sudo password."
    fail "Check: vault policy read tf-policy   ($VAULT_BECOME_DATA_PATH must be absent)"
  elif printf '%s' "$out" | grep 'permission denied' >/dev/null; then
    pass "denied with 403 permission denied — the become password is Ansible's alone"
    info "the same denial through Ansible:  make ansible-deny"
  else
    fail "command failed, but not with 'permission denied'. Read the error above; that is a connectivity or path problem, not a policy proof."
  fi
  printf '\n'
}

# ── CHECK 3 ───────────────────────────────────────────────────────
check_shadow_matches_vault() {
  hr; printf '  CHECK 3 — /etc/shadow on the target holds the hash Vault holds\n'; hr

  if ! ssh_target_running; then
    warn "container $SSH_TARGET_CONTAINER is not running — CHECK 3 skipped"
    info "Terraform owns it:  make tf-plan && make tf-apply"
    printf '\n'
    return
  fi

  local shadow_hash
  # cut -d: -f2 is the crypt field. Nothing is printed but its prefix.
  shadow_hash="$(target_exec sh -c "grep '^${SSH_TARGET_USER}:' /etc/shadow 2>/dev/null | cut -d: -f2" 2>/dev/null | tr -d '\r\n')"

  if [[ -z "$shadow_hash" ]]; then
    fail "no shadow entry for '${SSH_TARGET_USER}' in the container — is the account named differently?"
    info "look:  docker exec $SSH_TARGET_CONTAINER getent passwd"
    printf '\n'
    return
  fi

  info "shadow field : ${shadow_hash:0:3}...  (${#shadow_hash} chars)"

  case "$shadow_hash" in
    '!'*|'*'|'')
      fail "the account has NO usable password (field starts with ! or *)."
      fail "Ansible has not set it yet. Run:  source ./scripts/ansible-approle-env.sh && make ansible-run"
      ;;
    "$BECOME_HASH")
      pass "the hash on the host is byte-identical to secret/ansible/become.password_hash"
      info "which means Ansible — not the operator, not docker env — set that password"
      ;;
    *)
      fail "the host's hash DIFFERS from the one in Vault."
      info "either the secret was rotated after the last play, or something else set the password."
      info "fix:  source ./scripts/ansible-approle-env.sh && make ansible-run"
      ;;
  esac
  printf '\n'
}

# ── CHECK 4 ───────────────────────────────────────────────────────
check_sudo_requires_password() {
  hr; printf '  CHECK 4 — sudo on the target refuses to run without a password\n'; hr

  if ! ssh_target_running; then
    warn "container $SSH_TARGET_CONTAINER is not running — CHECK 4 skipped"
    printf '\n'
    return
  fi

  # docker exec -u, NOT `su`. Alpine's `su` is a BusyBox applet whose option
  # set differs from shadow's, and `su -s` is not portable across the two.
  # Letting docker pick the uid sidesteps the question entirely.
  local out code
  out="$(target_exec_user sh -c 'sudo -k -n /bin/true' 2>&1)"; code=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  info "exit code: $code"

  if (( code == 0 )); then
    fail "sudo is STILL PASSWORDLESS. ansible_become_password is decoration."
    fail "The image appends '${SSH_TARGET_USER} ALL=(ALL) NOPASSWD: ALL' to /etc/sudoers on every"
    fail "container start. Re-run the play:  source ./scripts/ansible-approle-env.sh && make ansible-run"
  elif printf '%s' "$out" | grep -i 'password is required' >/dev/null; then
    pass "sudo answered 'a password is required' — the NOPASSWD rule is gone"
  else
    fail "sudo failed, but not with 'a password is required'. Read the error above."
  fi

  # The sudoers rule itself, as the file actually holds it.
  printf '\n'
  info "\$ docker exec $SSH_TARGET_CONTAINER grep -c 'NOPASSWD' /etc/sudoers"
  local nopass
  nopass="$(target_exec sh -c "grep -c '^${SSH_TARGET_USER}.*NOPASSWD' /etc/sudoers 2>/dev/null" 2>/dev/null | tr -d '\r\n')"
  info "NOPASSWD rules for ${SSH_TARGET_USER}: ${nopass:-0}   (0 is correct)"

  # The stamp PLAY 2 wrote as root. Only the Vault password could authorise it.
  if target_exec test -f "$PHASE3_STAMP" 2>/dev/null; then
    pass "$PHASE3_STAMP exists — a privileged write happened, authorised by the Vault password"
    target_exec sed -n '3,7p' "$PHASE3_STAMP" 2>/dev/null | sed 's/^/      /'
  else
    fail "$PHASE3_STAMP is missing — PLAY 2 never completed a privileged task"
  fi
  printf '\n'
}

# ── CHECK 5 ───────────────────────────────────────────────────────
check_key_never_on_disk() {
  hr; printf '  CHECK 5 — the deploy key authenticates from memory, and is nowhere on disk\n'; hr

  # 5a — nothing on this machine looks like the private key.
  local key_hits
  # The signature is ASSEMBLED HERE, never written out whole. The first
  # version of this check matched the phrase BEGIN OPENSSH ... PRIVATE KEY and
  # found itself, plus both write-ups that describe it: three false
  # positives and a FAIL on a clean repo. Matching the longer PEM delimiter
  # instead failed the same way as soon as the fix was documented.
  #
  # Splitting it means the complete string exists in no file this scan
  # reads. Nothing is exempted from the scan - not the docs, not this
  # script - because a key pasted into a write-up is still a key.
  local pem_head='-----BEGIN OPENSSH' pem_tail='PRIVATE KEY-----' pem
  pem="${pem_head} ${pem_tail}"

  # Cheap insurance. An empty pattern makes `grep -F -e ""` match every file
  # on the machine, which would turn this check into a wall of false FAILs
  # that nobody reads. A detector that can fail open is worse than none.
  [[ -n "$pem_head" && -n "$pem_tail" && ${#pem} -gt 20 ]] \
    || { fail "CHECK 5 could not build its search pattern - the check did NOT run"; return; }

  # Two patterns, deliberately. -F is a literal match; the second is a
  # regex requiring the delimiter alone on its own line, which is what the
  # first line of a real key file looks like. The first catches a key
  # embedded in a log as an escaped one-line JSON string, where the
  # delimiter sits mid-line and the anchored form would miss it.
  key_hits="$( { grep -rlF --binary-files=without-match -e "$pem" \
                   "$REPO_ROOT" "$HOME/.ansible" "$VAULT_LAB_HOME" 2>/dev/null || true
                 grep -rlE --binary-files=without-match -e "^${pem}[[:space:]]*\$" \
                   "$REPO_ROOT" "$HOME/.ansible" "$VAULT_LAB_HOME" 2>/dev/null || true
               } | grep -v '/\.git/' | sort -u || true)"
  if [[ -z "$key_hits" ]]; then
    pass "no OpenSSH private key in the repo, ~/.ansible or ~/.vault-lab"
  else
    fail "private key material found on disk:"
    printf '%s\n' "$key_hits" | sed 's/^/        /'
    info "shred it, then re-run the play — nothing in Phase 3 writes a key file"
  fi

  if ! ssh_target_running; then
    warn "container $SSH_TARGET_CONTAINER is not running — the login half of CHECK 5 is skipped"
    printf '\n'
    return
  fi

  # 5b — a throwaway agent, the key on stdin, one ssh login, then nothing.
  local agent_out whoami_out
  agent_out="$(ssh-agent -s 2>/dev/null)" || { fail "ssh-agent would not start"; printf '\n'; return; }
  eval "$agent_out" >/dev/null
  V3_AGENT_PID="${SSH_AGENT_PID:-}"

  # The key travels Vault -> command substitution -> ssh-add's stdin.
  # printf is a builtin, so it never becomes a process argument.
  if ! printf '%s\n' "$(VAULT_TOKEN="$ANS_TOKEN" vault kv get -field=private_key secret/ssh/deploy 2>/dev/null)" \
       | ssh-add -t 60 - >/dev/null 2>&1; then
    fail "could not load secret/ssh/deploy into an agent — is the stored key intact?"
    info "check:  ./scripts/verify-phase1.sh   (CHECK 2 parses the key)"
    printf '\n'
    return
  fi
  info "key loaded into a throwaway agent with a 60s lifetime — no file was created"

  ( umask 077; mkdir -p "$VAULT_LAB_HOME"; : >> "$LAB_KNOWN_HOSTS" )
  whoami_out="$(ssh -o BatchMode=yes \
                    -o StrictHostKeyChecking=accept-new \
                    -o UserKnownHostsFile="$LAB_KNOWN_HOSTS" \
                    -o ConnectTimeout=8 \
                    -o IdentitiesOnly=no \
                    -p "$SSH_TARGET_PORT" \
                    "${SSH_TARGET_USER}@${SSH_TARGET_ADDR}" 'id -un' 2>&1)"

  if [[ "$(printf '%s' "$whoami_out" | tr -d '[:space:]')" == "$SSH_TARGET_USER" ]]; then
    pass "ssh logged in as ${SSH_TARGET_USER} using a key that exists only in agent memory"
  else
    printf '%s\n' "$whoami_out" | sed 's/^/    /'
    fail "ssh could not authenticate with the Vault-held key"
    info "if this says REMOTE HOST IDENTIFICATION HAS CHANGED, the container was rebuilt:"
    info "    ssh-keygen -R '[${SSH_TARGET_ADDR}]:${SSH_TARGET_PORT}' -f $LAB_KNOWN_HOSTS"
  fi

  ssh-add -D >/dev/null 2>&1
  SSH_AGENT_PID="$V3_AGENT_PID" ssh-agent -k >/dev/null 2>&1
  V3_AGENT_PID=""
  info "agent killed — the only copy of the private key outside Vault is gone"
  printf '\n'
}

# ── CHECK 6 ───────────────────────────────────────────────────────
check_controller_hygiene() {
  hr; printf '  CHECK 6 — no Ansible artefact on this machine holds the secret\n'; hr

  # 6a — the decisive test: does the actual password appear in any file?
  # The pattern reaches grep on STDIN (-f -), never in argv.
  local hits=""
  if [[ -n "$BECOME_PW" ]]; then
    hits="$(printf '%s\n' "$BECOME_PW" \
            | grep -rlF --binary-files=without-match -f - \
                "$REPO_ROOT" "$HOME/.ansible" 2>/dev/null | grep -v '/\.git/' || true)"
    if [[ -z "$hits" ]]; then
      pass "the live become password appears in NO file under the repo or ~/.ansible"
    else
      fail "the become password is sitting in cleartext in:"
      printf '%s\n' "$hits" | sed 's/^/        /'
      info "shred those, then:  ./scripts/configure-phase3.sh --rotate && make ansible-run"
    fi
  else
    warn "no password read in CHECK 1 — the grep half of CHECK 6 is skipped"
  fi

  # 6b — the named vectors, one line each.
  local retries logs facts sockets tmpfiles
  retries="$(find "$REPO_ROOT" -name '*.retry' -not -path '*/.git/*' 2>/dev/null | wc -l)"
  logs="$(find "$REPO_ROOT" -maxdepth 2 \( -name 'ansible.log' -o -name 'ansible-*.log' \) 2>/dev/null | wc -l)"
  facts="$(find "$HOME/.ansible" -maxdepth 2 -type d -name 'fact_cache*' 2>/dev/null | wc -l)"
  sockets="$(find "$HOME/.ansible/cp" -type s 2>/dev/null | wc -l)"
  tmpfiles="$(find "$HOME/.ansible/tmp" -name 'AnsiballZ_*' 2>/dev/null | wc -l)"

  if (( retries == 0 )); then pass "no *.retry file anywhere in the repo"
  else fail "$retries *.retry file(s) — retry_files_enabled must be false in ansible/ansible.cfg"; fi

  if (( logs == 0 )); then pass "no ansible*.log in the repo"
  else fail "$logs ansible log file(s) in the repo — run: make ansible-leak-clean"; fi

  if (( facts == 0 )); then pass "no on-disk fact cache (fact_caching = memory)"
  else fail "$facts fact cache dir(s) under ~/.ansible — no_log does NOT protect a cached fact"; fi

  if (( tmpfiles == 0 )); then pass "no AnsiballZ payload left in ~/.ansible/tmp (pipelining = true)"
  else fail "$tmpfiles AnsiballZ payload(s) in ~/.ansible/tmp — module arguments are sitting on disk"; fi

  if (( sockets == 0 )); then
    pass "no live ControlMaster socket in ~/.ansible/cp"
  else
    warn "$sockets ControlMaster socket(s) in ~/.ansible/cp — an authenticated channel is still open"
    info "they expire in ControlPersist seconds (10s per ansible/ansible.cfg). Re-run to confirm."
  fi

  # 6c — the config that produced all of the above.
  local cfg="$REPO_ROOT/ansible/ansible.cfg"
  if [[ -f "$cfg" ]]; then
    local want ok_all=1
    for want in 'pipelining *= *true' 'fact_caching *= *memory' 'retry_files_enabled *= *false'; do
      grep -Eq "^[[:space:]]*$want" "$cfg" || { fail "ansible/ansible.cfg is missing: $want"; ok_all=0; }
    done
    (( ok_all )) && pass "ansible/ansible.cfg still sets pipelining, fact_caching and retry_files"
    if grep -Eq '^[[:space:]]*log_path *=' "$cfg"; then
      fail "ansible/ansible.cfg sets log_path — every task result would be written in cleartext"
    else
      pass "ansible/ansible.cfg does not set log_path"
    fi
  else
    fail "ansible/ansible.cfg is missing"
  fi

  if [[ -n "${ANSIBLE_LOG_PATH:-}" ]]; then
    fail "ANSIBLE_LOG_PATH is set in your environment ($ANSIBLE_LOG_PATH) — it OVERRIDES ansible.cfg"
    info "unset it before running anything:  unset ANSIBLE_LOG_PATH"
  else
    pass "ANSIBLE_LOG_PATH is not set in the environment"
  fi
  printf '\n'
}

# ── corroboration ─────────────────────────────────────────────────
show_capabilities() {
  hr; printf '  Capabilities, from each token'"'"'s own point of view\n'; hr
  printf '    ans -> %-34s : %s\n' "$VAULT_BECOME_DATA_PATH" \
    "$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities "$VAULT_BECOME_DATA_PATH" 2>/dev/null || echo '?')"
  printf '    tf  -> %-34s : %s\n' "$VAULT_BECOME_DATA_PATH" \
    "$(VAULT_TOKEN="$TF_TOKEN"  vault token capabilities "$VAULT_BECOME_DATA_PATH" 2>/dev/null || echo '?')"
  printf '    ans -> %-34s : %s\n' "secret/data/ssh/deploy" \
    "$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities secret/data/ssh/deploy 2>/dev/null || echo '?')"
  printf '    ans -> %-34s : %s\n' "$VAULT_DB_CREDS_PATH" \
    "$(VAULT_TOKEN="$ANS_TOKEN" vault token capabilities "$VAULT_DB_CREDS_PATH" 2>/dev/null || echo '?')"
  printf '\n'
  info "read on the become path for ansible, deny for terraform, and no create/update for either."
  printf '\n'
}

show_audit() {
  hr; printf '  Audit trail — how many times did Ansible authenticate?\n'; hr
  # ASSIGN FIRST, VALIDATE THE VALUE. Three traps live in the pipeline
  # this replaces, and all three were invisible:
  #
  #   1. `grep` exits 1 when it matches nothing. Under `pipefail` that
  #      failed the whole pipeline and fired the `|| warn "could not read
  #      the audit log"` branch - so "no ansible logins in this window"
  #      printed as "the audit log is unreadable".
  #   2. the select had no error filter, so a REFUSED login counted as an
  #      authentication. Same defect 4.1 shipped in the rotation block.
  #   3. `|| true` and not `|| printf '0'`: the fallback must write
  #      NOTHING, or it appends a second value to output the failed
  #      command already produced.
  local _logins _scanned
  _scanned="$(audit_tail 600 | wc -l | tr -d ' ')"
  [[ "$_scanned" =~ ^[0-9]+$ ]] || _scanned=""
  _logins="$(audit_tail 600 \
    | jq -c 'select(.type=="response"
                    and .request.path=="auth/approle/login"
                    and ((.error // "") == ""))
             | {time, policies: .response.auth.policies}' 2>/dev/null \
    | grep -F 'ansible-policy' | tail -n 5 || true)"

  if [[ -n "$_logins" ]]; then
    printf '%s\n' "$_logins" | sed 's/^/    /'
  elif [[ -z "$_scanned" || "$_scanned" == "0" ]]; then
    warn "could not read the audit log - is the vault container running?"
  else
    info "no ansible-policy login in the last ${_scanned} audit entries."
  fi

  printf '\n'
  info "ONE login per ansible-playbook run. verify-phase1.sh, verify-phase2.sh and"
  info "this script each mint one of their own, and make ansible-run sources the"
  info "helper again inside the recipe - so correlate by time with what you ran."
  info "Two within a second of each other from a SINGLE play is the real warning"
  info "sign: a Vault lookup is being re-evaluated. See docs section 5."
  info ""
  # A tail is a WINDOW, not a history. Same caption shape verify-phase4.sh
  # already carries - copied, not reinvented, so there is one story about
  # this and not two.
  info "WINDOW: audit_tail read the last ${_scanned:-?} entries. Anything older has"
  info "scrolled out of this query and is still in the file. A login count taken"
  info "from a tail is a LOWER BOUND and it SHRINKS as the log grows - the wrong"
  info "direction to be wrong in. Deeper:"
  info "    ./scripts/incident-response.sh --lines 8000 logins"
  info ""
  info "A DENIED login is excluded here on purpose and shows up in the next block"
  info "instead. Read the two as a pair: this one answers what HAPPENED, that one"
  info "answers what was ATTEMPTED."
  printf '\n'

  hr; printf '  Audit trail — the denial CHECK 2 just produced\n'; hr
  # `(.error // "") != ""` and NOT `.error != null`. Vault writes "" for a
  # successful request in some records, and "" is not null - so the old
  # form could list a SUCCESS as a denial. Both blocks normalise the same
  # way now, in opposite directions.
  local _denials
  _denials="$(audit_tail 200 \
    | jq -c 'select(.type=="response"
                    and ((.error // "") != "")
                    and (.request.path|test("ansible/become")))
             | {time, path: .request.path, policies: .auth.policies, error}' 2>/dev/null \
    | tail -n 1 || true)"

  if [[ -n "$_denials" ]]; then
    printf '%s\n' "$_denials" | sed 's/^/    /'
  else
    info "no denial on an ansible/become path in the last 200 audit entries."
    info "CHECK 2 above should have just produced one. If this is empty and CHECK 2"
    info "passed, the window is the limit, not the history."
  fi
  printf '\n'
  info "that JSON line is your SIEM rule: a machine identity reaching outside its scope."
  printf '\n'
}

main() {
  require_cmd vault jq docker ssh ssh-add ssh-agent ssh-keygen
  require_token
  require_docker

  banner "Phase 3 — verification"

  if ! seal_status_json >/dev/null 2>&1; then
    warn "no Vault API at $VAULT_ADDR — the container is not running."
    die  "start it:  ./scripts/bootstrap.sh --auto-unseal"
  fi
  if vault_sealed; then
    warn "Vault is SEALED. This is normal after a restart — the file backend"
    warn "persists the encrypted data but never the master key."
    die  "unseal it:  ./scripts/bootstrap.sh --auto-unseal  &&  source $ENV_FILE"
  fi

  become_secret_exists \
    || die "$VAULT_BECOME_PATH does not exist. Run: ./scripts/configure-phase3.sh"

  log "Minting single-use SecretIDs and 60m tokens for both roles"
  ANS_TOKEN="$(login_as ansible)"   || die "ansible AppRole login failed"
  TF_TOKEN="$(login_as terraform)"  || die "terraform AppRole login failed"
  ok "ansible token $(fp "$ANS_TOKEN")   terraform token $(fp "$TF_TOKEN")"
  printf '\n'

  check_ansible_can_read
  check_terraform_denied
  check_shadow_matches_vault
  check_sudo_requires_password
  check_key_never_on_disk
  check_controller_hygiene
  show_capabilities
  show_audit

  BECOME_PW=""; BECOME_HASH=""

  if (( RC == 0 )); then
    banner "PHASE 3 VERIFIED — sudo password from Vault, key never on disk, terraform still denied"
  else
    banner "PHASE 3 FAILED — see FAIL lines above"
  fi
  return $RC
}

main "$@"
