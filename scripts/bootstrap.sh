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
step_authenticate() {
  log "Authenticating with the bootstrap root token"
  local token policies ttl
  token="$(jq -r '.root_token' "$INIT_FILE")"
  [[ -n "$token" && "$token" != "null" ]] || die "no root_token in $INIT_FILE"
  export VAULT_TOKEN="$token"

  policies="$(vault token lookup -format=json | jq -r '.data.policies | join(",")')" \
    || die "token rejected — is $INIT_FILE from a previous, destroyed Vault?"
  ttl="$(vault token lookup -format=json | jq -r '.data.ttl')"

  ok "authenticated  token=$(fp "$token")  policies=[$policies]  ttl=${ttl}s (0 = never expires)"
  warn "This is a ROOT token. Use it for bootstrap only. Revoke it once Phase 2 is stable:"
  warn "    vault token revoke \"\$(jq -r .root_token $INIT_FILE)\""
}

# ── 6. env ────────────────────────────────────────────────────────
step_write_env() {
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
  printf '\n    %ssource %s%s\n\n' "$C_OK" "$ENV_FILE" "$C_RESET"
  printf '  Then:  ./scripts/configure.sh   # KV v2, secrets, policies, AppRole\n'
  printf '         ./scripts/verify-phase1.sh\n\n'
}

main "$@"
