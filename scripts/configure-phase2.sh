#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/configure-phase2.sh
#
# Everything Terraform needs, none of which Terraform is allowed to do
# itself. Terraform is a CONSUMER of Vault in this lab, not an
# administrator of it: a Terraform that could enable secrets engines and
# write policies would need a near-root token, which would delete the
# entire point of Phase 1.
#
#   1. postgres          started, bootstrapped (app_owner, appdb, vault_root)
#   2. database engine   mounted at database/, connection pg-appdb
#   3. rotate-root       the bootstrap password is destroyed immediately
#   4. role terraform    default_ttl 1h, max_ttl 24h
#   5. ssh/deploy-pub    public half of the deploy key, derived from ssh/deploy
#   6. policies          tf-policy + ansible-policy re-applied with Phase 2 paths
#
# Idempotent. Re-run it after ANY key rotation — step 5 repairs drift.
#
# Requires: source ~/.vault-lab/env.sh
# ══════════════════════════════════════════════════════════════════
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

RECONFIGURE_DB=0

CLEANUP_FILES=()
cleanup() {
  (( ${#CLEANUP_FILES[@]} )) || return 0
  shred -u "${CLEANUP_FILES[@]}" 2>/dev/null || rm -f "${CLEANUP_FILES[@]}" 2>/dev/null || true
}
trap cleanup EXIT

usage() {
  cat <<'USAGE'
configure-phase2.sh — Postgres, the Vault database secrets engine, and the
                      policy paths Terraform needs.

  ./scripts/configure-phase2.sh                   create anything missing
  ./scripts/configure-phase2.sh --reconfigure-db  rewrite database/config/pg-appdb
                                                  with a fresh root password
  ./scripts/configure-phase2.sh --help

Requires an authenticated session:  source ~/.vault-lab/env.sh
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --reconfigure-db) RECONFIGURE_DB=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                die "unknown argument: $1  (try --help)" ;;
  esac
done

# ── 1. preflight + postgres ───────────────────────────────────────
step_preflight() {
  log "Preflight"
  require_cmd vault jq curl docker openssl ssh-keygen
  require_docker
  require_token
  lab_home_init
  pg_env_init

  # Fail fast and readably. A sealed Vault answers 503 to everything, which
  # otherwise shows up as a wall of confusing API errors before the first check.
  if ! seal_status_json >/dev/null 2>&1; then
    warn "no Vault API at $VAULT_ADDR — the container is not running."
    die  "start it:  ./scripts/bootstrap.sh --auto-unseal"
  fi
  if vault_sealed; then
    warn "Vault is SEALED. This is normal after a restart — the file backend"
    warn "persists the encrypted data but never the master key."
    die  "unseal it:  ./scripts/bootstrap.sh --auto-unseal  &&  source $ENV_FILE"
  fi


  # Same reasoning as bootstrap.sh: only guard against a FOREIGN listener, or
  # this refuses to work on every run after the first.
  if pg_container_running; then
    skip "postgres container already running — skipping the port-${PG_HOST_PORT} check"
  else
    require_port_free "$PG_HOST_PORT"
  fi
  ok "operator token present, docker reachable, host port ${PG_HOST_PORT} usable"
}

step_postgres_up() {
  log "Starting PostgreSQL"
  compose up -d postgres >/dev/null 2>&1 \
    || die "docker compose could not start postgres. Run: cd $COMPOSE_DIR && docker compose --profile prod up postgres"

  if ! wait_for_pg 60; then
    warn "PostgreSQL did not become ready within 60s. Container log:"
    printf '\n'
    compose logs --tail=25 postgres 2>&1 | sed 's/^/    /'
    printf '\n'
    warn "If the log says 'database files are incompatible', the named volume was"
    warn "created by a different major version. Destroy it and start over:"
    printf '\n      cd %s && docker compose --profile prod down -v\n\n' "$COMPOSE_DIR"
    die "postgres is not ready"
  fi
  ok "postgres ready — published on 127.0.0.1:${PG_HOST_PORT}, container port 5432"
}

step_postgres_bootstrap() {
  log "Applying vault/postgres-init.sql over the container's local socket"
  local sql="$REPO_ROOT/vault/postgres-init.sql"
  [[ -f "$sql" ]] || die "missing $sql"

  if ! psql_root -f - < "$sql" > /tmp/pg-init.$$ 2>&1; then
    warn "postgres bootstrap failed:"
    sed 's/^/    /' /tmp/pg-init.$$ >&2
    rm -f /tmp/pg-init.$$
    die "fix the SQL error above and re-run"
  fi
  sed 's/^/    /' /tmp/pg-init.$$
  rm -f /tmp/pg-init.$$
  ok "app_owner, appdb and vault_root present"
}

# ── 2/3. database secrets engine ──────────────────────────────────
step_db_engine() {
  if vault_db_mounted; then
    skip "database secrets engine already mounted at ${VAULT_DB_MOUNT}/"
  else
    vault secrets enable -path="$VAULT_DB_MOUNT" database >/dev/null
    ok "database secrets engine mounted at ${VAULT_DB_MOUNT}/"
  fi

  if vault_db_connection_exists && (( ! RECONFIGURE_DB )); then
    skip "connection ${VAULT_DB_MOUNT}/config/${VAULT_DB_CONNECTION} exists  (--reconfigure-db to rewrite)"
    return
  fi

  local pw
  pw="$(openssl rand -base64 24 | tr -d '\n/+=')"

  # The throwaway password travels on stdin twice and never enters argv.
  # It is valid for the handful of seconds between here and rotate-root.
  printf "ALTER ROLE %s WITH PASSWORD '%s';\n" "$PG_VAULT_ROLE" "$pw" \
    | psql_root -q -o /dev/null \
    || die "could not set a bootstrap password on ${PG_VAULT_ROLE}"

  if ! printf '%s' "$pw" | vault write "${VAULT_DB_MOUNT}/config/${VAULT_DB_CONNECTION}" \
        plugin_name="postgresql-database-plugin" \
        allowed_roles="$VAULT_DB_ROLE" \
        connection_url="postgresql://{{username}}:{{password}}@postgres:5432/${PG_DB}?sslmode=disable" \
        username="$PG_VAULT_ROLE" \
        password_authentication="scram-sha-256" \
        verify_connection=true \
        password=- >/dev/null 2>/tmp/dbcfg.$$; then

    if grep -q 'password_authentication' /tmp/dbcfg.$$; then
      warn "this plugin build rejected password_authentication=scram-sha-256; retrying without it."
      warn "Consequence: the root password crosses the Vault->Postgres hop in cleartext"
      warn "(inside the compose network, but still cleartext). Note it in the report."
      rm -f /tmp/dbcfg.$$
      printf '%s' "$pw" | vault write "${VAULT_DB_MOUNT}/config/${VAULT_DB_CONNECTION}" \
          plugin_name="postgresql-database-plugin" \
          allowed_roles="$VAULT_DB_ROLE" \
          connection_url="postgresql://{{username}}:{{password}}@postgres:5432/${PG_DB}?sslmode=disable" \
          username="$PG_VAULT_ROLE" \
          verify_connection=true \
          password=- >/dev/null \
        || die "could not configure ${VAULT_DB_MOUNT}/config/${VAULT_DB_CONNECTION}"
    else
      sed 's/^/    /' /tmp/dbcfg.$$ >&2
      rm -f /tmp/dbcfg.$$
      die "could not configure ${VAULT_DB_MOUNT}/config/${VAULT_DB_CONNECTION}"
    fi
  fi
  rm -f /tmp/dbcfg.$$
  pw=""
  ok "connection ${VAULT_DB_CONNECTION} configured  (verify_connection=true, so Vault proved it can log in)"

  vault write -force "${VAULT_DB_MOUNT}/rotate-root/${VAULT_DB_CONNECTION}" >/dev/null \
    || die "rotate-root failed — the bootstrap password is still live, re-run with --reconfigure-db"
  ok "rotate-root done — the bootstrap password is now dead and ONLY Vault knows ${PG_VAULT_ROLE}'s password"
  warn "consequence: destroy Vault's storage without destroying the postgres volume and"
  warn "${PG_VAULT_ROLE} becomes unmanageable. Tear both down together, or re-run --reconfigure-db."
}

# ── 4. role ───────────────────────────────────────────────────────
step_db_role() {
  local create r1 payload

  # IN ROLE app_owner is what makes this work end to end: the minted role
  # inherits CONNECT and CREATE on appdb, and may create objects OWNED BY
  # app_owner — so a schema built by a 1-hour credential outlives it.
  create="CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE \"${PG_APP_OWNER}\";"

  # Revocation. DROP ROLE and nothing else, and that is a correction:
  #
  # REASSIGN OWNED and DROP OWNED both require MEMBERSHIP on the roles involved
  # ("REASSIGN OWNED requires membership on both the source role(s) and the
  # target role" -- PostgreSQL docs). A CREATEROLE role is auto-granted ADMIN
  # OPTION on the roles it creates, but ADMIN OPTION is not membership. So
  # vault_root cannot reassign, every revocation fails with
  #     ERROR: permission denied to reassign objects (SQLSTATE 42501)
  # and Vault retries with exponential backoff FOREVER while the database login
  # stays alive. Observed on 2026-08-22: five orphaned logins in one session.
  #
  # DROP ROLE needs only CREATEROLE + ADMIN OPTION, which vault_root has, and it
  # revokes role memberships automatically. It is sufficient here because the
  # dynamic role owns nothing by design -- postgresql_schema.deploy is created
  # with owner = app_owner. If that invariant is ever broken, DROP ROLE fails
  # loudly in the Vault server log instead of silently leaving a credential
  # behind, which is the failure mode you want.
  r1="DROP ROLE IF EXISTS \"{{name}}\";"

  payload="$(jq -n \
    --arg db     "$VAULT_DB_CONNECTION" \
    --arg create "$create" \
    --arg r1 "$r1" \
    '{db_name: $db,
      creation_statements:   [$create],
      revocation_statements: [$r1],
      default_ttl: "1h",
      max_ttl:     "24h"}')"

  printf '%s' "$payload" | vault write "${VAULT_DB_MOUNT}/roles/${VAULT_DB_ROLE}" - >/dev/null \
    || die "could not write ${VAULT_DB_MOUNT}/roles/${VAULT_DB_ROLE}"

  ok "role ${VAULT_DB_ROLE} -> ${VAULT_DB_CONNECTION}  default_ttl=1h  max_ttl=24h"
  log "    read path: ${VAULT_DB_CREDS_PATH}  (each read mints a new database login)"
}

# ── 5. ssh/deploy-pub ─────────────────────────────────────────────
step_deploy_pub() {
  local pub_src pub_dst tmp fpr

  pub_src="$(vault kv get -field=public_key secret/ssh/deploy 2>/dev/null)" \
    || die "cannot read secret/ssh/deploy — run ./scripts/configure.sh first"
  [[ -n "$pub_src" ]] || die "secret/ssh/deploy has no public_key field"

  tmp="$VAULT_LAB_HOME/.pub.$$"
  CLEANUP_FILES+=("$tmp")
  ( umask 077; printf '%s\n' "$pub_src" > "$tmp" )
  fpr="$(ssh-keygen -lf "$tmp" 2>/dev/null | awk '{print $2}')" || fpr=""
  rm -f "$tmp"
  [[ -n "$fpr" ]] || die "the public_key at secret/ssh/deploy does not parse as an SSH key"

  if pub_dst="$(vault kv get -field=public_key secret/ssh/deploy-pub 2>/dev/null)" \
     && [[ "$pub_dst" == "$pub_src" ]]; then
    skip "secret/ssh/deploy-pub already matches secret/ssh/deploy  ($fpr)"
    return
  fi

  # Stored without a trailing newline: it goes straight into a container
  # environment variable, and a stray newline there is a debugging afternoon.
  printf '%s' "$pub_src" | vault kv put secret/ssh/deploy-pub public_key=- >/dev/null
  ok "secret/ssh/deploy-pub written from secret/ssh/deploy  ($fpr)"
  log "    a public key is not confidential. It is in Vault so the PAIR has one"
  log "    source of truth — which is what lets Phase 4 rotate both halves at once."
}

# ── 6. policies ───────────────────────────────────────────────────
step_policies() {
  local p f
  for p in tf-policy ansible-policy; do
    f="$REPO_ROOT/vault/${p}.hcl"
    [[ -f "$f" ]] || die "missing policy file: $f"
    vault policy write "$p" "$f" >/dev/null
    ok "policy re-applied: $p  ($(grep -c '^path ' "$f") paths)"
  done
  warn "tokens minted BEFORE this point still carry the old policy. Phase 2 paths"
  warn "only appear in tokens issued from now on — mint a fresh one before testing."
}

main() {
  banner "Phase 2 — configure"

  step_preflight
  step_postgres_up
  step_postgres_bootstrap
  step_db_engine
  step_db_role
  step_deploy_pub
  step_policies

  printf '\n'
  banner "Configured"
  printf '  Run Terraform (each target mints its own single-use SecretID):\n\n'
  printf '    make tf-init\n'
  printf '    make tf-plan\n'
  printf '    make tf-apply\n\n'
  printf '  Then:  ./scripts/verify-phase2.sh\n\n'
}

main "$@"
