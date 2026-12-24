#!/usr/bin/env bash
# ==================================================================
# scripts/configure-operator.sh                            PHASE 4.3
#
# The operator identity: a named human login with a least-privilege
# policy, replacing the bootstrap root token that every `vault` call in
# this repo has run as since Phase 1.
#
#   ./scripts/configure-operator.sh                  create/update it   (ROOT)
#   ./scripts/configure-operator.sh --probe          measure it         (ROOT or operator)
#   ./scripts/configure-operator.sh --probe-audit    the sys/audit question (ROOT)
#   ./scripts/configure-operator.sh --revoke-root    kill root          (ROOT, needs --yes)
#   ./scripts/configure-operator.sh --recovery       the 3am ceremony   (no Vault needed)
#   ./scripts/configure-operator.sh --help
#
# ORDER MATTERS AND IT IS NOT NEGOTIABLE:
#
#   1. run it with no flags, as root                  creates the identity
#   2. source ./scripts/operator-env.sh               become the operator
#   3. --probe, and READ the table                    what it can and cannot do
#   4. run every configure script and every rotate    the real proof
#      mode as the operator
#   5. --revoke-root --yes                            only now
#
# Step 4 is the proof. A policy file that LOOKS complete and a policy
# that IS complete differ by one path, and you find out which you have
# at the next rotation - which is the worst possible moment, because by
# then root is gone. Reading the policy is not the test. Running the
# lab is.
#
# Requires: source ~/.vault-lab/env.sh   (the ROOT token, for setup)
# ==================================================================
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

MODE="setup"
ASSUME_YES=0
RC=0

pass() { printf '%s  PASS%s  %s\n' "$C_OK"  "$C_RESET" "$*"; }
fail() { printf '%s  FAIL%s  %s\n' "$C_ERR" "$C_RESET" "$*"; RC=1; }
info() { printf '    %s\n' "$*"; }
step() { printf '\n'; hr; printf '  %s\n' "$*"; hr; }

usage() {
  cat <<'USAGE'
configure-operator.sh - the human operator identity that replaces root.

  ./scripts/configure-operator.sh                create or update the identity
  ./scripts/configure-operator.sh --probe        print its REAL capabilities
  ./scripts/configure-operator.sh --probe-audit  does sys/audit need sudo here?
  ./scripts/configure-operator.sh --revoke-root  revoke the bootstrap root token
        --yes                                    required; it is irreversible
  ./scripts/configure-operator.sh --recovery     generate-root, step by step
  ./scripts/configure-operator.sh --help

Setup and --revoke-root need the ROOT token:  source ~/.vault-lab/env.sh
--probe works as either identity. --recovery needs no Vault at all.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --probe)        MODE="probe";        shift ;;
    --probe-audit)  MODE="probe-audit";  shift ;;
    --revoke-root)  MODE="revoke-root";  shift ;;
    --recovery)     MODE="recovery";     shift ;;
    --yes)          ASSUME_YES=1;        shift ;;
    -h|--help)      usage; exit 0 ;;
    *)              die "unknown argument: $1  (try --help)" ;;
  esac
done

POLICY_FILE="$OPERATOR_POLICY_FILE"

# ── what MUST be denied ───────────────────────────────────────────
# The list lives in scripts/lib/common.sh :: operator_must_deny, so this
# script and scripts/verify-phase4.sh CHECK 7 assert the SAME list rather
# than two lists that drift. It is hardcoded there, NOT derived from the
# policy file, and that is the point: a list derived from the file could
# never catch the file granting one of these.
MUST_DENY=()
while IFS= read -r _d; do [[ -n "$_d" ]] && MUST_DENY+=("$_d"); done < <(operator_must_deny)
(( ${#MUST_DENY[@]} > 0 )) || die "operator_must_deny returned nothing - is scripts/lib/common.sh at 4.3?"

# `sys/policies/acl/operator-policy` must be exactly read - it is not a
# deny and it is not a write. Checked separately from the list above.
EXACT_CAPS_PATH="sys/policies/acl/operator-policy"
EXACT_CAPS_WANT="read"

# ── parse the policy file ─────────────────────────────────────────
# One parser, in scripts/lib/common.sh, shared with verify-phase4.sh
# CHECK 7. Emits <path><TAB><cap,cap,...>, one line per path block, in
# file order - so the table this feeds can never drift from the file it
# claims to describe.
policy_paths() { policy_file_paths "$POLICY_FILE"; }

# ── log in as the operator, without putting the password anywhere ──
# Prints the token on stdout. Everything else goes to stderr so this can
# be used in a command substitution.
operator_login() {
  local user="$1" pw token
  printf '    operator password for %s (hidden): ' "$user" > /dev/tty
  IFS= read -r -s pw < /dev/tty
  printf '\n' > /dev/tty
  [[ -n "$pw" ]] || { warn "empty password"; return 1; }

  if ! token="$(printf '%s' "$pw" \
                | vault write -field=token "auth/userpass/login/${user}" password=- 2>&1)"; then
    pw=""
    warn "login failed:"
    # REDACTED through the same shape .gitleaks.toml's `vault-token` rule
    # matches. On this path $token holds vault's stderr, not a token - but
    # "holds an error, not a credential" is an assumption about a future
    # vault version's output, and this file must not be the place that
    # assumption is tested.
    printf '%s\n' "$token" | sed -E 's/hv[sbr]\.[A-Za-z0-9_-]{8,}/<redacted token>/g' | sed 's/^/    /' >&2
    return 1
  fi
  pw=""
  printf '%s' "$token"
}

# ══════════════════════════════════════════════════════════════════
# SETUP
# ══════════════════════════════════════════════════════════════════
step_preflight_setup() {
  step "PREFLIGHT"
  require_cmd vault jq
  require_token

  if ! seal_status_json >/dev/null 2>&1; then
    warn "no Vault API at $VAULT_ADDR - the container is not running."
    die  "start it:  ./scripts/bootstrap.sh --auto-unseal"
  fi
  vault_sealed && die "Vault is SEALED. ./scripts/bootstrap.sh --auto-unseal"

  [[ -f "$POLICY_FILE" ]] || die "missing policy file: $POLICY_FILE"

  local pol
  pol="$(vault token lookup -format=json 2>/dev/null | jq -r '.data.policies | join(",")')" \
    || die "VAULT_TOKEN is set but rejected - source $ENV_FILE"
  pass "token accepted  policies=[$pol]"

  case ",$pol," in
    *,root,*) info "this is the root token, which is what setup needs." ;;
    *)        warn "this is NOT a root token. Creating an auth method and writing"
              warn "operator-policy both need capabilities operator-policy does not"
              warn "grant itself, on purpose. If this fails with 403, that is why:"
              warn "    ./scripts/configure-operator.sh --recovery" ;;
  esac
  warn_inherited_addr
}

step_userpass_mount() {
  step "1 - the userpass auth method"
  if vault auth list -format=json 2>/dev/null | jq -e '."userpass/"' >/dev/null 2>&1; then
    skip "userpass auth method already enabled"
    return
  fi
  vault auth enable userpass >/dev/null \
    || die "could not enable userpass. sys/auth/userpass is a sudo-protected path; this needs the root token."
  ok "userpass auth method enabled at auth/userpass/"
  log "    a human method, deliberately. AppRole is machine authentication and"
  log "    an operator AppRole means a long-lived SecretID on disk - see the"
  log "    header of scripts/operator-env.sh."
}

step_policy() {
  step "2 - operator-policy"
  vault policy write "$OPERATOR_POLICY" "$POLICY_FILE" >/dev/null \
    || die "could not write $OPERATOR_POLICY"
  local n
  n="$(grep -c '^path ' "$POLICY_FILE" || true)"
  ok "policy applied: $OPERATOR_POLICY  (${n} paths, no wildcards)"

  # Assert the LIVE policy, not the file. Same reason configure-phase3.sh
  # asserts its own: a policy file that was edited but never applied is
  # the most common cause of "but I granted that path".
  local live
  live="$(vault policy read "$OPERATOR_POLICY" 2>/dev/null || true)"
  if printf '%s' "$live" | grep -F 'sys/policies/acl/operator-policy' >/dev/null; then
    ok "the LIVE operator-policy carries its own read-only self-reference"
  else
    die "operator-policy in Vault does not match the file - the write did not take"
  fi
  if printf '%s' "$live" | grep -E '^[[:space:]]*capabilities.*"sudo"' >/dev/null; then
    die "operator-policy grants sudo. That is not an operator identity. Read vault/operator-policy.hcl."
  fi
  ok "the LIVE operator-policy grants sudo nowhere"
}

step_user() {
  step "3 - the operator login"
  local user="$OPERATOR_USERPASS_USER" pw pw2 existed=0

  if vault read -format=json "auth/userpass/users/${user}" >/dev/null 2>&1; then
    existed=1
    skip "user '${user}' already exists - this will reset its password and policy list"
  fi

  printf '\n'
  info "Choose a password for the '${user}' identity. It is never written to a"
  info "file, never passed as an argument, and never printed. If you lose it the"
  info "recovery path is the generate-root ceremony:  --recovery"
  printf '\n'
  printf '    new password (hidden): ' > /dev/tty
  IFS= read -r -s pw < /dev/tty; printf '\n' > /dev/tty
  printf '    again  (hidden): '      > /dev/tty
  IFS= read -r -s pw2 < /dev/tty; printf '\n' > /dev/tty

  [[ -n "$pw" ]]      || die "empty password"
  [[ "$pw" == "$pw2" ]] || { pw=""; pw2=""; die "the two passwords differ"; }
  pw2=""
  (( ${#pw} >= 12 )) || { pw=""; die "use at least 12 characters - this identity provisions every secret in the lab"; }

  # ONE pipeline: printf builtin -> jq -Rs (reads the value from STDIN,
  # so it is not in jq's argv either) -> vault write <path> -, which
  # reads the whole JSON body from stdin. The password exists in one
  # shell variable and in three pipes, and in no file, no argv and no
  # environment. Same shape configure-phase3.sh uses for the become
  # secret and configure-phase2.sh uses for database/roles/terraform.
  printf '%s' "$pw" \
    | jq -Rs '{password: .,
               token_policies: "operator-policy",
               token_ttl:      "8h",
               token_max_ttl:  "24h"}' \
    | vault write "auth/userpass/users/${user}" - >/dev/null \
    || { pw=""; die "could not write auth/userpass/users/${user}"; }
  pw=""

  if (( existed )); then
    ok "user '${user}' updated  -> [operator-policy]  token_ttl=8h  token_max_ttl=24h"
  else
    ok "user '${user}' created  -> [operator-policy]  token_ttl=8h  token_max_ttl=24h"
  fi
  log "    token_ttl=8h is the whole point: this credential EXPIRES. The root"
  log "    token it replaces had ttl=0, which means never."
  warn "tokens minted BEFORE this point still carry the old policy list. Log in"
  warn "again after any change here:  source ./scripts/operator-env.sh"
}

main_setup() {
  banner "Phase 4.3 - the operator identity"
  step_preflight_setup
  step_userpass_mount
  step_policy
  step_user

  printf '\n'
  banner "Identity created. It has NOT been proven yet, and root is still alive."
  printf '  In this order, and do not skip step 3:\n\n'
  printf '    1. source ./scripts/operator-env.sh\n'
  printf '    2. ./scripts/configure-operator.sh --probe\n'
  printf '    3. run the WHOLE lab as the operator - make configure, make configure2,\n'
  printf '       make configure3, make rotate-plan, make rotate-keys-plan,\n'
  printf '       make close-window, make rotate, make verify-all\n'
  printf '    4. ./scripts/configure-operator.sh --revoke-root --yes\n\n'
  printf '  Step 3 is the only thing that finds a missing path while root can still\n'
  printf '  fix it. docs/phase4-rotation.md section 8.4 is the checklist.\n\n'
}

# ══════════════════════════════════════════════════════════════════
# PROBE - what can it REALLY do
# ══════════════════════════════════════════════════════════════════
main_probe() {
  banner "Phase 4.3 - the operator identity, measured"
  require_cmd vault jq
  require_token
  [[ -f "$POLICY_FILE" ]] || die "missing policy file: $POLICY_FILE"

  local user="$OPERATOR_USERPASS_USER" tok own_pol
  own_pol="$(vault token lookup -format=json 2>/dev/null | jq -r '.data.policies | join(",")')" \
    || die "VAULT_TOKEN is set but rejected"

  case ",$own_pol," in
    *,operator-policy,*)
      info "VAULT_TOKEN already carries operator-policy - measuring THAT token."
      tok="$VAULT_TOKEN" ;;
    *)
      info "VAULT_TOKEN carries [$own_pol]. A capability table taken with the"
      info "wrong token measures the wrong identity, so this logs in as '${user}'."
      printf '\n'
      tok="$(operator_login "$user")" || die "cannot measure what will not log in" ;;
  esac

  local json pol ttl disp
  json="$(VAULT_TOKEN="$tok" vault token lookup -format=json 2>/dev/null)" \
    || die "the operator token does not look itself up"
  pol="$(printf  '%s' "$json" | jq -r '.data.policies | join(",")')"
  ttl="$(printf  '%s' "$json" | jq -r '.data.ttl')"
  disp="$(printf '%s' "$json" | jq -r '.data.display_name')"

  step "IDENTITY"
  info "$(printf '%-24s %s' 'display_name' "$disp")"
  info "$(printf '%-24s %s' 'policies'     "[$pol]")"
  info "$(printf '%-24s %ss' 'ttl'         "$ttl")"
  printf '\n'
  case ",$pol," in
    *,root,*) fail "this token carries ROOT. Everything below is meaningless." ;;
    *)        pass "not root" ;;
  esac
  if [[ "$ttl" == "0" ]]; then
    fail "ttl=0 - this token never expires. A root token's giveaway."
  else
    pass "ttl is finite (${ttl}s) - the credential ages out on its own"
  fi

  step "GRANTED - every path in vault/operator-policy.hcl, asked of Vault"
  printf '    %-52s %-22s %s\n' "PATH" "DECLARED" "LIVE"
  printf '    %-52s %-22s %s\n' "----" "--------" "----"
  local p want live c gap=0
  while IFS=$'\t' read -r p want; do
    [[ -n "$p" ]] || continue
    live="$(VAULT_TOKEN="$tok" vault token capabilities "$p" 2>/dev/null || printf '?')"
    printf '    %-52s %-22s %s\n' "$p" "$want" "$live"
    # DECLARED must be a SUBSET of LIVE. It is not equality: the `default`
    # policy is attached too and legitimately adds capabilities on some of
    # these paths. A missing declared capability is the failure.
    for c in ${want//,/ }; do
      # `vault token capabilities` prints its list COMMA-SPACE separated:
      #   create, read, update
      # The guard needs a space on BOTH sides of $c so that `read` cannot
      # match inside `create`, so a bare `case " $live "` only ever matches
      # the LAST element. Normalise the commas away first.
      case " ${live//,/ } " in
        *" $c "*) : ;;
        *) gap=$(( gap + 1 ))
           printf '    %s^^ missing: %s%s\n' "$C_ERR" "$c" "$C_RESET" ;;
      esac
    done
  done < <(policy_paths)
  printf '\n'
  if (( gap == 0 )); then
    pass "every capability declared in the policy file is live on this token"
  else
    fail "$gap declared capability/capabilities are NOT live"
    info "the policy file was edited but not applied:  ./scripts/configure-operator.sh"
  fi

  step "MUST SAY DENY - the deliberate holes"
  local d
  for d in "${MUST_DENY[@]}"; do
    live="$(VAULT_TOKEN="$tok" vault token capabilities "$d" 2>/dev/null || printf '?')"
    if [[ "$live" == "deny" ]]; then
      printf '    %-52s %s%s%s\n' "$d" "$C_OK" "$live" "$C_RESET"
    else
      printf '    %-52s %s%s%s\n' "$d" "$C_ERR" "$live" "$C_RESET"
      fail "$d is NOT denied - it reports [$live]"
    fi
  done
  printf '\n'
  live="$(VAULT_TOKEN="$tok" vault token capabilities "$EXACT_CAPS_PATH" 2>/dev/null || printf '?')"
  if [[ "$live" == "$EXACT_CAPS_WANT" ]]; then
    pass "$EXACT_CAPS_PATH is exactly [$EXACT_CAPS_WANT] - it can see its own scope and not change it"
  else
    fail "$EXACT_CAPS_PATH reports [$live], expected exactly [$EXACT_CAPS_WANT]"
  fi

  step "THE ESCALATION THIS IDENTITY STILL HAS"
  info "sys/policies/acl/tf-policy and .../ansible-policy are writable, because"
  info "all three configure scripts re-apply both files. Anything holding that"
  info "can widen tf-policy, mint a terraform SecretID with the grant above, and"
  info "log in as a role that is now root-equivalent. Two hops."
  info ""
  info "It is not removable without breaking the brief. What bounds it:"
  info "  - this token cannot write its OWN policy (the line above)"
  info "  - every sys/policies/acl/ write is query 5 of scripts/incident-response.sh"
  info "  - verify-phase4.sh CHECK 7 asserts the LIVE machine policies still deny"
  info "    what their must-fails depend on"
  info "Detective, not preventive. Say that out loud in the report."

  # A token we minted here is ours to clean up. One we were handed is not.
  [[ "$tok" != "${VAULT_TOKEN:-}" ]] && VAULT_TOKEN="$tok" vault token revoke -self >/dev/null 2>&1
  tok=""

  printf '\n'
  hr
  if (( RC == 0 )); then
    banner "MEASURED - the table above is what this identity can do"
  else
    banner "NOT AS SPECIFIED - see the FAIL lines"
  fi
  return $RC
}

# ══════════════════════════════════════════════════════════════════
# PROBE-AUDIT - does sys/audit need sudo on THIS build?
# ══════════════════════════════════════════════════════════════════
# Measured, not asserted. HashiCorp documents sys/audit as a
# sudo-protected endpoint, but "documented" and "true of the binary in
# front of you" are different claims, and this whole phase turns on the
# answer. So: build a scratch policy that grants read+list on sys/audit
# and NO sudo, mint a token with it, and run `vault audit list`.
#
#   denied  -> sudo is genuinely required. configure.sh must degrade,
#              and this policy must not grant it. That is the design.
#   allowed -> sudo is NOT required on this build, and operator-policy
#              could carry a plain read. Say so and decide again.
#
# Needs the ROOT token: minting a token with an arbitrary policy is
# auth/token/create, which operator-policy deliberately denies.
main_probe_audit() {
  banner "Phase 4.3 - is sys/audit sudo-protected on THIS build?"
  require_cmd vault jq
  require_token

  local probe_pol="operator-audit-probe" tok out cleanup_pol=0

  step "1 - a scratch policy: read+list on sys/audit, no sudo"
  printf 'path "sys/audit" {\n  capabilities = ["read", "list"]\n}\n' \
    | vault policy write "$probe_pol" - >/dev/null \
    || die "could not write the scratch policy - this needs the root token"
  cleanup_pol=1
  ok "wrote policy '$probe_pol'"
  # shellcheck disable=SC2064
  trap "vault policy delete $probe_pol >/dev/null 2>&1 || true" EXIT

  step "2 - a token carrying ONLY that policy"
  tok="$(vault token create -policy="$probe_pol" -ttl=2m -field=token 2>/dev/null)" \
    || die "could not mint a probe token - this needs the root token"
  ok "minted a 2-minute probe token $(fp "$tok")"
  info "capabilities on sys/audit: $(VAULT_TOKEN="$tok" vault token capabilities sys/audit 2>/dev/null || printf '?')"

  step "3 - the measurement:  vault audit list"
  set +e
  out="$(VAULT_TOKEN="$tok" vault audit list 2>&1)"
  local code=$?
  set -e
  printf '%s\n' "$out" | sed 's/^/    /'
  printf '\n'
  info "exit code: $code"
  printf '\n'

  if (( code != 0 )) && printf '%s' "$out" | grep -F 'permission denied' >/dev/null; then
    pass "read+list WITHOUT sudo is DENIED -> sys/audit is sudo-protected here"
    info "This is the answer the design assumed. operator-policy leaves sys/audit"
    info "out entirely, scripts/configure.sh step 1 degrades to a behavioural"
    info "probe (common.sh :: audit_device_live), and enabling the audit device"
    info "stays a one-time root action."
  elif (( code == 0 )); then
    fail "read+list WITHOUT sudo SUCCEEDED -> sys/audit is NOT sudo-protected here"
    info "Then the decision is open again, and it is still a decision: a plain"
    info "read on sys/audit would let configure.sh step 1 detect the device"
    info "without degrading. It would NOT let this identity delete the device,"
    info "because sys/audit/file is a different path and is still absent."
    info "If you take that route, add ONLY:"
    info '    path "sys/audit" { capabilities = ["read"] }'
    info "and re-run --probe. Do not add sys/audit/* and do not add sudo."
  else
    fail "the call failed, but not with 'permission denied'. Read the output above:"
    info "that is a connectivity or path problem, not a policy answer."
  fi

  VAULT_TOKEN="$tok" vault token revoke -self >/dev/null 2>&1 || true
  tok=""
  if (( cleanup_pol )); then
    vault policy delete "$probe_pol" >/dev/null 2>&1 || true
    ok "scratch policy '$probe_pol' deleted"
  fi
  trap - EXIT

  printf '\n'
  info "To confirm the CLI shape on this build:"
  info "    vault path-help sys/audit"
  info "    vault read sys/policy/operator-policy   # or: vault policy read operator-policy"
  printf '\n'
  return $RC
}

# ══════════════════════════════════════════════════════════════════
# REVOKE ROOT
# ══════════════════════════════════════════════════════════════════
main_revoke_root() {
  banner "Phase 4.3 - revoking the bootstrap root token"
  require_cmd vault jq
  require_token

  local user="$OPERATOR_USERPASS_USER" root_tok tok pol

  step "0 - this operation needs the ROOT token"
  # Not a nicety. operator-policy denies auth/token/revoke AND
  # auth/userpass/users/<user>, both of which this function needs, so run
  # as the operator it dies below on "the user does not exist" - which is
  # false, and which sends you to re-run setup on a healthy identity.
  #
  # The property underneath: the identity that runs the lab cannot kill
  # the identity that created it. Revoking root is root's own last act.
  local pol_now
  pol_now="$(vault token lookup -format=json 2>/dev/null | jq -r '.data.policies | join(",")')" || pol_now=""
  case ",$pol_now," in
    *,root,*)
      ok "current token carries root - correct for this operation" ;;
    *)
      warn "this needs the ROOT token. The current one carries [${pol_now:-unknown}]."
      warn "operator-policy denies auth/token/revoke and auth/userpass/users/${user},"
      warn "so the operator CANNOT revoke root. That separation is deliberate:"
      warn "a stolen operator token cannot lock you out by killing root."
      warn ""
      warn "Put the root token back in this shell, then re-run:"
      printf '\n    make resume\n    source ~/.vault-lab/env.sh\n    make revoke-root-yes\n\n'
      die "not revoking - wrong identity" ;;
  esac

  step "1 - is there a root token to revoke?"
  [[ -s "$INIT_FILE" ]] || die "$INIT_FILE not found - nothing to read a root token out of"
  root_tok="$(jq -r '.root_token // empty' "$INIT_FILE")"
  if [[ -z "$root_tok" ]]; then
    ok "$INIT_FILE carries no .root_token field - nothing to revoke"
    info "That is not the same as 'root is dead'. See step 4."
    printf '\n'
    main_recovery
    return 0
  fi
  ok "$INIT_FILE carries a root token $(fp "$root_tok")"

  step "2 - REFUSING unless the operator identity actually works"
  vault read -format=json "auth/userpass/users/${user}" >/dev/null 2>&1 \
    || die "auth/userpass/users/${user} does not exist. Run ./scripts/configure-operator.sh first."
  ok "user '${user}' exists"

  info "logging in as '${user}' - if this fails, root stays alive"
  tok="$(operator_login "$user")" || die "the operator cannot log in. NOT revoking anything."
  pol="$(VAULT_TOKEN="$tok" vault token lookup -format=json 2>/dev/null | jq -r '.data.policies | join(",")')" \
    || { VAULT_TOKEN="$tok" vault token revoke -self >/dev/null 2>&1 || true
         die "the operator token does not look itself up. NOT revoking anything."; }
  case ",$pol," in
    *,operator-policy,*) ok "operator token works  policies=[$pol]" ;;
    *) VAULT_TOKEN="$tok" vault token revoke -self >/dev/null 2>&1 || true
       die "the operator token carries [$pol], not operator-policy. NOT revoking anything." ;;
  esac

  # A read the operator MUST be able to do, tried for real. Cheap, and it
  # catches a policy that was created but never applied.
  VAULT_TOKEN="$tok" vault kv metadata get -format=json "$VAULT_BECOME_PATH" >/dev/null 2>&1 \
    || { VAULT_TOKEN="$tok" vault token revoke -self >/dev/null 2>&1 || true
         die "the operator cannot read $VAULT_BECOME_PATH metadata. NOT revoking anything."; }
  ok "the operator can reach $VAULT_BECOME_PATH - the policy is live, not just written"
  VAULT_TOKEN="$tok" vault token revoke -self >/dev/null 2>&1 || true
  tok=""

  step "3 - what you are about to lose, and what you are NOT"
  info "LOSE: the token in $INIT_FILE stops working immediately. Every shell"
  info "      still holding it, and ~/.vault-lab/env.sh if it still has it,"
  info "      start failing with 'permission denied'."
  info ""
  info "NOT LOSE: $INIT_FILE is EXACTLY as dangerous afterwards. Three of its"
  info "      five shares still reconstruct a root token with"
  info "      'vault operator generate-root'. Revoking root moves the risk from"
  info "      a bearer token to a quorum ceremony. It does not remove it, and a"
  info "      report that says 'root was revoked' without that sentence is"
  info "      overselling. threat-model row 42."
  printf '\n'

  if (( ! ASSUME_YES )); then
    warn "not revoking. This is irreversible for the TOKEN (the identity comes"
    warn "back only through the ceremony below). Re-run with --yes when the"
    warn "whole lab has been run as the operator:"
    printf '\n    ./scripts/configure-operator.sh --revoke-root --yes\n\n'
    main_recovery
    return 0
  fi

  step "4 - revoking"
  log "\$ vault token revoke <the root token from $INIT_FILE>"
  vault token revoke "$root_tok" >/dev/null \
    || die "revoke failed - is your current VAULT_TOKEN still valid?"
  ok "revoked"

  # Prove it, from the outside. A revoke that returned 0 and a token that
  # is actually dead are different claims.
  if VAULT_TOKEN="$root_tok" vault token lookup >/dev/null 2>&1; then
    fail "the root token STILL LOOKS ITSELF UP. It is not dead."
  else
    pass "the root token no longer authenticates - measured, not assumed"
  fi
  root_tok=""

  printf '\n'
  info "Optional hygiene, and it is only hygiene:"
  info "    jq 'del(.root_token)' $INIT_FILE > $INIT_FILE.new \\"
  info "      && mv $INIT_FILE.new $INIT_FILE && chmod 600 $INIT_FILE"
  info "That removes a revoked - therefore worthless - string. The five shares"
  info "are what make the file the crown jewels, and they are still in it."
  printf '\n'
  info "Now, in this order:"
  info "    source ./scripts/operator-env.sh"
  info "    make verify4          # CHECK 8 should now PASS"
  info "    make verify-all"
  printf '\n'
  main_recovery
  return $RC
}

# ══════════════════════════════════════════════════════════════════
# RECOVERY - the 3am ceremony
# ══════════════════════════════════════════════════════════════════
main_recovery() {
  hr
  printf '  THE WAY BACK: generating a new root token from 3 of 5 shares\n'
  hr
  cat <<'CEREMONY'

  Use this when the operator policy turns out to be short by one path, or
  the operator password is lost, or anything else needs a capability
  operator-policy deliberately does not have. It needs no existing token -
  it needs the QUORUM. That is the whole design.

  Vault 2.0 added a condition. It answers 403 to generate-root when the
  caller has no token, whatever shares it holds, and the operator's token is
  refused too. Step 0 opens the ceremony in Vault's configuration file and
  step 5 closes it again.

  Shares live in ~/.vault-lab/init.json .unseal_keys_b64[] (all five, one
  laptop - threat-model rows 1 and 42; in production they are five people).

    # 0. open the ceremony. The restart seals Vault; make resume unseals it.
    echo 'enable_unauthenticated_access = ["generate-root"]' >> vault/config.hcl
    docker restart vault && make resume

    # 1. start the ceremony. Prints a Nonce and a one-time OTP.
    #    WRITE BOTH DOWN. The OTP is shown once and decodes the result.
    vault operator generate-root -init

    # 2. supply three shares. Run this THREE times, one share each time,
    #    pasting the same nonce. It prompts for the key.
    vault operator generate-root -nonce=<nonce>

    #    The third one prints "Encoded Token".

    # 3. decode it with the OTP from step 1.
    vault operator generate-root -decode=<encoded token> -otp=<otp>

    # 4. use it, then GIVE IT BACK. A generated root token is the same
    #    thing you just spent a phase removing.
    export VAULT_TOKEN=<the decoded token>
    ...fix whatever needed fixing...
    ./scripts/configure-operator.sh          # policy, and a new password
    vault token revoke -self

    # 5. close it. Do not leave without this one.
    sed -i '/enable_unauthenticated_access/d' vault/config.hcl
    docker restart vault && make resume
    vault operator generate-root -init       # must answer 403 again
    git status --short                       # must print nothing

  Abandon a half-finished ceremony with:   vault operator generate-root -cancel
  Check whether one is in progress with:   vault operator generate-root -status

  Rehearsed on Vault 2.0.4 on 2026-12-24, all six steps. Without step 0 it
  stops at step 1 with "permission denied". After a Vault upgrade, confirm
  the flag names before you need them, while it is not 3am:

    vault operator generate-root -help

CEREMONY
  printf '\n'
}

case "$MODE" in
  probe)        main_probe ;;
  probe-audit)  main_probe_audit ;;
  revoke-root)  main_revoke_root ;;
  recovery)     main_recovery ;;
  *)            main_setup ;;
esac
