#!/usr/bin/env bash
# ==================================================================
# scripts/operator-env.sh - SOURCE this, do not execute it.
#
#   source ./scripts/operator-env.sh
#
# Logs in as the HUMAN operator identity and exports a scoped,
# TTL-bounded VAULT_TOKEN. This is what replaces
#
#   source ~/.vault-lab/env.sh      # the bootstrap ROOT token
#
# from Phase 4.3 onward.
#
# WHY USERPASS AND NOT APPROLE, which is what every other identity in
# this repo uses:
#
#   AppRole is MACHINE authentication. It is a RoleID staged on disk
#   plus a SecretID handed over by a broker at run time, and this repo
#   is strict about it: secret_id_ttl=10m, secret_id_num_uses=1,
#   response-wrapped, minted fresh for every single walk. That design
#   only works because something else - the operator - is standing
#   there holding a credential to mint with.
#
#   There is no broker for a human at a keyboard. An operator AppRole
#   would mean a long-lived SecretID sitting in ~/.vault-lab, which is
#   exactly the thing the terraform and ansible roles refuse to have,
#   and it would be a bearer credential with no second factor and no
#   name attached to it.
#
#   userpass is a human authentication method: something the person
#   knows, typed at a prompt, never written down by this script. It
#   also gives every request a display_name of `userpass-operator` in
#   the audit log, which is what makes query 1 of
#   scripts/incident-response.sh able to answer "who".
#
#   Production would use OIDC against the company IdP and inherit MFA,
#   group mapping and deprovisioning from it. That needs an identity
#   provider this lab does not have. Vault also has a login-MFA feature
#   that can sit in front of userpass; whether this build's edition
#   exposes it is a question to answer with `vault path-help
#   sys/mfa/method` rather than an assumption.
#
# WHAT TOUCHES DISK, AND WHAT DOES NOT:
#
#   The PASSWORD never does. It is read with `read -r -s` from /dev/tty
#   and pushed onto vault's stdin with a printf builtin, so it is never
#   in argv (/proc/<pid>/cmdline, mode 0444), never in this shell's
#   history, and never in a file.
#
#   The TOKEN does - it is written to ~/.vault-lab/env.sh, mode 0600,
#   outside the repo, because a dozen `make` targets each start their
#   own shell and something has to survive between them. That is the
#   same file the root token used to sit in. What changed is WHAT sits
#   in it: an 8-hour, least-privilege, revocable token instead of a
#   root token that never expired. threat-model row 41 records the
#   residual.
#
# Requires: the identity to exist. Create it once with
#   ./scripts/configure-operator.sh      (needs the root token)
# ==================================================================
# shellcheck shell=bash

# Refuse to run as a subprocess: exports from a subprocess reach nobody.
if ! (return 0 2>/dev/null); then
  printf 'operator-env.sh must be SOURCED, not executed:\n\n    source ./scripts/operator-env.sh\n\n' >&2
  exit 1
fi

OPERATOR_ENV_SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$OPERATOR_ENV_SCRIPT_DIR/lib/common.sh"

# Never `die` here - this file runs inside your interactive shell and
# `exit` would close it. Same rule as tf-approle-env.sh.
operator_env() {
  local user pw token json pol ttl accessor disp

  user="${VAULT_OPERATOR_USER:-$OPERATOR_USERPASS_USER}"

  if ! seal_status_json >/dev/null 2>&1; then
    warn "no Vault API at $VAULT_ADDR - the container is not running."
    warn "    ./scripts/bootstrap.sh --auto-unseal"
    return 1
  fi
  if vault_sealed; then
    warn "Vault is SEALED. Unseal it first:"
    warn "    ./scripts/bootstrap.sh --auto-unseal"
    return 1
  fi

  if [[ ! -t 0 && ! -r /dev/tty ]]; then
    warn "no terminal to read a password from. This helper is interactive by"
    warn "design: the password is never taken from a file, an argument or an"
    warn "environment variable, because each of those is a place it would then live."
    return 1
  fi

  printf '    operator password for %s (hidden): ' "$user" > /dev/tty
  IFS= read -r -s pw < /dev/tty
  printf '\n' > /dev/tty

  if [[ -z "$pw" ]]; then
    warn "empty password - nothing sent to Vault"
    return 1
  fi

  # `password=-` reads the value from stdin. Same form configure.sh uses
  # for `vault kv put ... password=-` and configure-phase2.sh uses for
  # `public_key=-`; both have been run against this build for real.
  # printf is a bash builtin, so the value never becomes a process argument.
  if ! token="$(printf '%s' "$pw" \
                | vault write -field=token "auth/userpass/login/${user}" password=- 2>&1)"; then
    pw=""
    warn "login failed for user '${user}':"
    # REDACTED through the same shape .gitleaks.toml's `vault-token` rule
    # matches. On this path $token holds vault's stderr, not a token - but
    # "holds an error, not a credential" is an assumption about a future
    # vault version's output, and this file must not be the place that
    # assumption is tested.
    printf '%s\n' "$token" | sed -E 's/hv[sbr]\.[A-Za-z0-9_-]{8,}/<redacted token>/g' | sed 's/^/    /' >&2
    token=""
    warn "if this says 'invalid username or password', the identity may not exist yet:"
    warn "    ./scripts/configure-operator.sh      # needs the root token"
    warn "if it says 'permission denied', Vault has locked this login after five wrong"
    warn "passwords. Wait 15 minutes, then try again."
    return 1
  fi
  pw=""

  export VAULT_ADDR
  export VAULT_TOKEN="$token"
  token=""

  # Ask the token about itself rather than trusting what we just asked for.
  json="$(vault token lookup -format=json 2>/dev/null)" || json=""
  if [[ -z "$json" ]]; then
    warn "logged in, but the token will not look itself up. Something is wrong."
    return 1
  fi
  pol="$(printf '%s' "$json"      | jq -r '.data.policies | join(",")')"
  ttl="$(printf '%s' "$json"      | jq -r '.data.ttl')"
  accessor="$(printf '%s' "$json" | jq -r '.data.accessor')"
  disp="$(printf '%s' "$json"     | jq -r '.data.display_name')"

  # The failure this is here to catch: an operator-policy that was edited
  # but never applied, or a userpass user still carrying token_policies
  # from an earlier attempt. Both look identical until a rotation.
  case ",$pol," in
    *,root,*)
      warn "this token carries ROOT. That is not an operator identity."
      warn "    vault read auth/userpass/users/${user}" ;;
    *,operator-policy,*)
      : ;;
    *)
      warn "this token does NOT carry operator-policy. policies=[$pol]"
      warn "    ./scripts/configure-operator.sh   # re-applies the policy and the user" ;;
  esac

  # env.sh, rewritten. Same shape bootstrap.sh writes, so everything that
  # says `source ~/.vault-lab/env.sh` keeps working unchanged.
  lab_home_init
  ( umask 077
    {
      printf '# Generated by scripts/operator-env.sh at %s\n' "$(date -Is)"
      printf '# OPERATOR identity (%s), not the bootstrap root token.\n' "$disp"
      printf '# This token EXPIRES. Re-run: source ./scripts/operator-env.sh\n'
      printf '# Source this file. Never copy it into the repository.\n'
      printf 'export VAULT_ADDR=%q\n'     "$VAULT_ADDR"
      printf 'export VAULT_TOKEN=%q\n'    "$VAULT_TOKEN"
      printf 'export VAULT_LAB_HOME=%q\n' "$VAULT_LAB_HOME"
    } > "$ENV_FILE" )
  chmod 600 "$ENV_FILE"

  ok "authenticated  $(fp "$VAULT_TOKEN")  as=[$disp]  policies=[$pol]"
  ok "    ttl=${ttl}s  accessor=${accessor}  (correlate this with the audit log)"
  ok "    rewrote $ENV_FILE (mode 0600) - other shells can source it"
  log "    this token EXPIRES, unlike the root token it replaces. When a script"
  log "    says 'token rejected', that is the TTL, not a bug: source this again."
  log "    give it back early when you are done:  vault token revoke -self"
  return 0
}

# Propagate the real status. A sourced file returns the status of its LAST
# command, so a bare `unset` on the final line made a failed login look like
# success to whatever came next.
if operator_env; then
  unset OPERATOR_ENV_SCRIPT_DIR
  true
else
  unset OPERATOR_ENV_SCRIPT_DIR
  false
fi
