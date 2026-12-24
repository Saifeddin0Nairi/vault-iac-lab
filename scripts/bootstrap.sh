#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/bootstrap.sh
#
# Brings the file-backed Vault from cold to authenticated:
#   1. preflight        docker / vault / jq / curl present, daemon reachable
#   2. start            docker compose --profile prod up -d
#   3. init             5 Shamir shares, threshold 3   (idempotent)
#   4. unseal           3 of 5                          (idempotent)
#   5. authenticate     verify the session works
#   6. env              emit ~/.vault-lab/env.sh with VAULT_ADDR + VAULT_TOKEN
#
# Safe to re-run. Nothing here writes into the repository.
#
# Usage:
#   ./scripts/bootstrap.sh                 # unseal keys typed at a hidden prompt
#   ./scripts/bootstrap.sh --auto-unseal   # read shares from ~/.vault-lab/init.json
# ══════════════════════════════════════════════════════════════════
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

AUTO_UNSEAL=0

usage() {
  cat <<'USAGE'
bootstrap.sh — bring the file-backed Vault from cold to authenticated.

  ./scripts/bootstrap.sh                 unseal shares typed at a hidden prompt
  ./scripts/bootstrap.sh --auto-unseal   read shares from ~/.vault-lab/init.json
  ./scripts/bootstrap.sh --help

Idempotent. Writes nothing into the repository.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --auto-unseal) AUTO_UNSEAL=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)             die "unknown argument: $1  (try --help)" ;;
  esac
done

# ── 1. preflight ──────────────────────────────────────────────────
step_preflight() {
  log "Preflight"
  require_cmd docker jq curl vault
  require_docker
  warn_inherited_addr
  # On a resume the lab's own container already holds 8200. Only guard against
  # a FOREIGN listener, or this refuses to restart the very thing it started.
  if lab_container_running; then
    skip "lab container already running — skipping the port-8200 check"
  else
    require_port_free 8200
  fi
  lab_home_init
  # Phase 2 added a postgres service to the prod profile, and compose refuses
  # to start it without POSTGRES_PASSWORD. Generate it here so `make up` and
  # `make bootstrap` keep working exactly as they did in Phase 1.
  pg_env_init
  ok "docker, vault $(vault version | awk '{print $2}'), jq, curl present"
  ok "key material directory: $VAULT_LAB_HOME (mode 0700)"
}

# ── 2. start ──────────────────────────────────────────────────────
step_start() {
  log "Starting the file-backend Vault"
  if ! compose up -d; then
    warn "docker compose could not start the container."
    warn "On WSL2 this is almost always a port-8200 collision with the systemd"
    warn "'vault' service that the hashicorp .deb installs and starts. Clear it:"
    printf '\n      sudo systemctl disable --now vault && sudo systemctl mask vault\n'
    printf '      cd %s && docker compose --profile prod down\n\n' "$COMPOSE_DIR"
    warn "If port 8200 is free and it still fails, restart Docker Desktop —"
    warn "its port-forwarder returns HTTP 500 when it is in a bad state."
    die "then re-run: ./scripts/bootstrap.sh --auto-unseal"
  fi
  if ! wait_for_api 45; then
    warn "Vault API did not answer at $VAULT_ADDR within 45s. Container log:"
    printf '\n'
    compose logs --tail=25 vault 2>&1 | sed 's/^/    /'
    printf '\n'
    if compose logs --tail=200 vault 2>&1 | grep 'address already in use' >/dev/null; then
      warn "'address already in use' INSIDE the container means the listener is"
      warn "defined twice — usually because the command passes -config= on top of"
      warn "the entrypoint's own -config=/vault/config. The command in"
      warn "vault/docker-compose.yml must be exactly: command: [\"server\"]"
    elif compose logs --tail=200 vault 2>&1 | grep -i 'failed to lock memory' >/dev/null; then
      warn "mlock failure — ensure vault/config.hcl has disable_mlock = true"
    fi
    die "fix the above, then: cd $COMPOSE_DIR && docker compose --profile prod down && cd - && ./scripts/bootstrap.sh --auto-unseal"
  fi
  ok "API responding at $VAULT_ADDR"
}

# ── 3. init ───────────────────────────────────────────────────────
step_init() {
  if vault_initialized; then
    skip "already initialised"
    [[ -s "$INIT_FILE" ]] || die "Vault is initialised but $INIT_FILE is missing. Without 3 of 5 shares this data is UNRECOVERABLE. If this is a throwaway lab: ./scripts/teardown.sh"
    return
  fi

  log "Initialising: 5 key shares, threshold 3"
  vault operator init -key-shares=5 -key-threshold=3 -format=json > "$INIT_FILE"
  chmod 600 "$INIT_FILE"

  ok "initialised — $(jq -r '.unseal_keys_b64 | length' "$INIT_FILE") shares written to $INIT_FILE (mode 0600)"
  warn "$INIT_FILE IS THE CROWN JEWELS."
  warn "3 of 5 shares + the root token = total compromise of every secret this Vault will ever hold."
  warn "It sits outside the repo, and the block-vault-artifacts pre-commit hook refuses it by filename."
  warn "Production equivalent: auto-unseal against KMS/HSM, recovery shares split across 5 people."
}

# ── 4. unseal ─────────────────────────────────────────────────────
# The share travels on curl's stdin via a printf builtin: it never enters
# argv (/proc/<pid>/cmdline is world-readable) and never enters bash history.
unseal_one() {
  local key="$1" resp progress threshold
  resp="$(printf '{"key":"%s"}' "$key" \
          | curl -sS -X PUT --data @- "$VAULT_ADDR/v1/sys/unseal" || true)"

  if printf '%s' "$resp" | jq -e '(.errors // []) | length > 0' >/dev/null 2>&1; then
    warn "share rejected: $(printf '%s' "$resp" | jq -r '.errors | join("; ")')"
    return 1
  fi

  progress="$(printf '%s' "$resp" | jq -r '.progress // 0')"
  threshold="$(printf '%s' "$resp" | jq -r '.t // 3')"
  if printf '%s' "$resp" | jq -e '.sealed == false' >/dev/null 2>&1; then
    ok "unseal progress ${threshold}/${threshold} — UNSEALED"
  else
    log "unseal progress ${progress}/${threshold}"
  fi
  return 0
}

step_unseal() {
  if ! vault_sealed; then
    skip "already unsealed"
    return
  fi

  local threshold shares i key
  threshold="$(seal_status_json | jq -r '.t')"
  shares="$(seal_status_json | jq -r '.n')"
  log "Vault is sealed — need $threshold of $shares shares"

  if (( AUTO_UNSEAL )); then
    warn "--auto-unseal: reading shares from $INIT_FILE. Convenience over safety; never on a shared host."
    [[ -s "$INIT_FILE" ]] || die "$INIT_FILE not found"
    for (( i = 0; i < threshold; i++ )); do
      key="$(jq -r ".unseal_keys_b64[$i]" "$INIT_FILE")"
      unseal_one "$key" || die "share $((i+1)) rejected"
      key=""
    done
  else
    for (( i = 1; i <= threshold; i++ )); do
      read -r -s -p "    share $i/$threshold (hidden): " key < /dev/tty
      printf '\n'
      [[ -n "$key" ]] || die "empty share"
      unseal_one "$key" || die "share $i rejected — check you pasted a distinct share"
      key=""
    done
  fi

  if vault_sealed; then
    die "still sealed after $threshold shares — run: vault operator unseal -reset"
  fi
  ok "unsealed"
}

# ── 5. authenticate ───────────────────────────────────────────────
# Deliberately NOT `vault login`: that writes the token in cleartext to
# ~/.vault-token and leaves it there indefinitely, and puts it in argv on
# the way. An exported VAULT_TOKEN lives in the process environment
# (/proc/<pid>/environ, mode 0400 owner-only) instead.
# PHASE 4.3. Set when the bootstrap root token is gone - missing from
# init.json, or present and revoked. It is a STATE, not an error: after
# ./scripts/configure-operator.sh --revoke-root it is the normal one, and
# `make resume` runs every morning.
ROOT_DEAD=0

root_is_gone_note() {
  warn "The bootstrap root token no longer authenticates. That is the Phase 4.3"
  warn "end state, not a fault. Vault is up and unsealed; authenticate as the"
  warn "OPERATOR instead:"
  printf '\n    %ssource ./scripts/operator-env.sh%s\n\n' "$C_OK" "$C_RESET"
  warn "If you need a capability operator-policy does not have, the way back is"
  warn "the quorum, not this file:"
  warn "    ./scripts/configure-operator.sh --recovery"
  warn ""
  warn "$INIT_FILE is NOT less dangerous than it was. Three of its five shares"
  warn "still reconstruct a root token. The risk moved; it did not vanish."
}

step_authenticate() {
  log "Authenticating with the bootstrap root token"
  local token policies ttl

  # `// empty` rather than a bare .root_token: jq prints the STRING "null"
  # for a missing key, and comparing against that string is how this used
  # to be written. empty gives an empty result and one thing to test.
  token="$(jq -r '.root_token // empty' "$INIT_FILE")"

  # CASE 1 - scrubbed. `jq del(.root_token)` after the revocation.
  if [[ -z "$token" || "$token" == "null" ]]; then
    ROOT_DEAD=1
    skip "no root_token in $INIT_FILE"
    root_is_gone_note
    return
  fi

  # CASE 2 - present, and dead. Revoking a token does not remove it from
  # the file it was written to, so this is the COMMON case: scrubbing the
  # field is optional hygiene and buys nothing.
  export VAULT_TOKEN="$token"
  if ! policies="$(vault token lookup -format=json 2>/dev/null | jq -r '.data.policies | join(",")')" \
     || [[ -z "$policies" ]]; then
    ROOT_DEAD=1
    unset VAULT_TOKEN
    skip "the root token in $INIT_FILE is REJECTED"
    root_is_gone_note
    return
  fi

  ttl="$(vault token lookup -format=json | jq -r '.data.ttl')"

  ok "authenticated  token=$(fp "$token")  policies=[$policies]  ttl=${ttl}s (0 = never expires)"
  warn "This is a ROOT token, and ttl=0 means it never expires. Use it for"
  warn "bootstrap only. Phase 4.3 replaces it with a named operator identity:"
  warn "    ./scripts/configure-operator.sh"
  warn "    source ./scripts/operator-env.sh"
  warn "    ./scripts/configure-operator.sh --revoke-root --yes"
}

# ── 6. env ────────────────────────────────────────────────────────
# Does ~/.vault-lab/env.sh already hold a token that WORKS? Sourced in a
# subshell so nothing leaks into this one. Used only when root is gone: an
# 8-hour operator token written by scripts/operator-env.sh must not be
# thrown away by a `make resume` that runs later in the same session.
env_token_valid() {
  [[ -s "$ENV_FILE" ]] || return 1
  (
    set +u
    # shellcheck source=/dev/null
    source "$ENV_FILE" >/dev/null 2>&1 || exit 1
    [[ -n "${VAULT_TOKEN:-}" ]] || exit 1
    vault token lookup >/dev/null 2>&1
  )
}

step_write_env() {
  # PHASE 4.3. With no root token there is nothing to write into env.sh,
  # and two different right answers depending on what is already there.
  if (( ROOT_DEAD )); then
    if env_token_valid; then
      skip "$ENV_FILE already holds a token that still works - left untouched"
      log  "    that is your operator session:  source $ENV_FILE"
      return
    fi
    {
      printf '# Generated by scripts/bootstrap.sh at %s\n' "$(date -Is)"
      printf '# NO VAULT_TOKEN. The bootstrap root token is gone (Phase 4.3) and\n'
      printf '# this script has no credential to put here. Authenticate yourself:\n'
      printf '#     source ./scripts/operator-env.sh\n'
      printf '# Source this file. Never copy it into the repository.\n'
      printf 'export VAULT_ADDR=%q\n'      "$VAULT_ADDR"
      printf 'export VAULT_LAB_HOME=%q\n'  "$VAULT_LAB_HOME"
    } > "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    ok "wrote $ENV_FILE (mode 0600) with VAULT_ADDR only - no token"
    return
  fi

  {
    printf '# Generated by scripts/bootstrap.sh at %s\n' "$(date -Is)"
    printf '# Source this file. Never copy it into the repository.\n'
    printf 'export VAULT_ADDR=%q\n'      "$VAULT_ADDR"
    printf 'export VAULT_TOKEN=%q\n'     "$VAULT_TOKEN"
    printf 'export VAULT_LAB_HOME=%q\n'  "$VAULT_LAB_HOME"
  } > "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  ok "wrote $ENV_FILE (mode 0600)"
}

main() {
  banner "Phase 1 — bootstrap"
  step_preflight
  step_start
  step_init
  step_unseal
  step_authenticate
  step_write_env

  printf '\n'
  banner "Vault is up, unsealed and authenticated"
  vault status
  printf '\n'
  warn "A script cannot export into the shell that invoked it — that is a"
  warn "property of fork(), not a bug. Load the session yourself:"
  if (( ROOT_DEAD )); then
    printf '\n    %ssource ./scripts/operator-env.sh%s\n\n' "$C_OK" "$C_RESET"
    printf '  That logs in as the operator and rewrites %s with an\n' "$ENV_FILE"
    printf '  8-hour, least-privilege token. Then, as usual:\n\n'
    printf '    ./scripts/verify-phase1.sh\n'
    printf '    make verify-all\n\n'
  else
    printf '\n    %ssource %s%s\n\n' "$C_OK" "$ENV_FILE" "$C_RESET"
    printf '  Then:  ./scripts/configure.sh   # KV v2, secrets, policies, AppRole\n'
    printf '         ./scripts/verify-phase1.sh\n\n'
  fi
}

main "$@"
