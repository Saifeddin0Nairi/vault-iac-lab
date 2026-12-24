#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/lib/common.sh — shared helpers. SOURCE this, do not execute.
# ══════════════════════════════════════════════════════════════════
# shellcheck shell=bash

# Variables here are consumed by the scripts that source this file.
# shellcheck disable=SC2034

# ── Paths ─────────────────────────────────────────────────────────
COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$COMMON_DIR/../.." && pwd)"
COMPOSE_DIR="$REPO_ROOT/vault"

# Key material lives OUTSIDE the repo. This is not a style preference.
VAULT_LAB_HOME="${VAULT_LAB_HOME:-$HOME/.vault-lab}"
INIT_FILE="$VAULT_LAB_HOME/init.json"
ENV_FILE="$VAULT_LAB_HOME/env.sh"
APPROLE_DIR="$VAULT_LAB_HOME/approle"

# The lab's Vault is always plaintext on loopback, so do NOT inherit VAULT_ADDR
# from the environment. The hashicorp .deb ships /etc/profile.d/vault.sh which
# sets VAULT_ADDR=https://127.0.0.1:8200 for its own systemd server — inheriting
# that sends every request in this repo to the wrong scheme, and possibly to a
# completely different Vault. Override deliberately with VAULT_LAB_ADDR.
VAULT_LAB_ADDR="${VAULT_LAB_ADDR:-http://127.0.0.1:8200}"
INHERITED_VAULT_ADDR=""
if [[ -n "${VAULT_ADDR:-}" && "$VAULT_ADDR" != "$VAULT_LAB_ADDR" ]]; then
  INHERITED_VAULT_ADDR="$VAULT_ADDR"
fi
VAULT_ADDR="$VAULT_LAB_ADDR"
export VAULT_ADDR

COMPOSE_CMD=(docker compose --profile prod)

# ── Logging ───────────────────────────────────────────────────────
if [[ -t 1 ]]; then
  C_RESET=$'\033[0m'; C_INFO=$'\033[0;36m'; C_OK=$'\033[0;32m'
  C_WARN=$'\033[0;33m'; C_ERR=$'\033[0;31m'; C_DIM=$'\033[0;90m'
else
  C_RESET=''; C_INFO=''; C_OK=''; C_WARN=''; C_ERR=''; C_DIM=''
fi

log()  { printf '%s[*]%s %s\n' "$C_INFO" "$C_RESET" "$*"; }
ok()   { printf '%s[+]%s %s\n' "$C_OK"   "$C_RESET" "$*"; }
skip() { printf '%s[=]%s %s\n' "$C_DIM"  "$C_RESET" "$*"; }
warn() { printf '%s[!]%s %s\n' "$C_WARN" "$C_RESET" "$*" >&2; }
die()  { printf '%s[x]%s %s\n' "$C_ERR"  "$C_RESET" "$*" >&2; exit 1; }

hr()   { printf '%s\n' "────────────────────────────────────────────────────────────"; }
banner() { hr; printf '  %s\n' "$*"; hr; }

# ── Preflight ─────────────────────────────────────────────────────
require_cmd() {
  local c m missing=()
  for c in "$@"; do
    command -v "$c" >/dev/null 2>&1 || missing+=("$c")
  done
  (( ${#missing[@]} == 0 )) && return 0

  warn "missing required command(s): ${missing[*]}"
  for m in "${missing[@]}"; do
    case "$m" in
      vault)
        printf '    vault  : ./scripts/00-install-prereqs.sh\n' ;;
      docker)
        printf '    docker : enable WSL integration in Docker Desktop ->\n'
        printf '             Settings -> Resources -> WSL Integration -> your distro,\n'
        printf '             Apply & Restart, then open a NEW shell.\n' ;;
      ssh-keygen)
        printf '    ssh-keygen: sudo apt-get install -y openssh-client\n' ;;
      openssl)
        printf '    openssl: sudo apt-get install -y openssl\n' ;;
      ansible-playbook|ansible-galaxy|ansible-inventory)
        # NOT a package name. `apt-get install ansible-playbook` fails, and
        # Ubuntu 24.04's `ansible-core` is 2.16, which cannot install
        # community.hashi_vault 7.x at all. pipx, and the venv name matters:
        # `ansible` and `ansible-core` are different packages and pipx makes
        # one venv per package. See docs/phase3-ansible-vault.md section 2.
        printf '    %s: NOT an apt package. ansible-core >= 2.17 via pipx:\n' "$m"
        printf '             pipx list | grep -E "package (ansible|ansible-core)"\n'
        printf '             pipx install ansible-core && pipx inject ansible-core hvac\n'
        printf '             # if pipx already lists "package ansible": pipx inject ansible hvac\n'
        printf '             readlink -f ~/.local/bin/ansible   # which venv actually runs\n' ;;
      *)
        printf '    %-10s: sudo apt-get install -y %s\n' "$m" "$m" ;;
    esac
  done
  exit 1
}

require_docker() {
  docker info >/dev/null 2>&1 \
    || die "cannot reach the Docker daemon. On WSL2, start Docker Desktop and enable WSL integration for this distro."
}

require_token() {
  [[ -n "${VAULT_TOKEN:-}" ]] \
    || die "VAULT_TOKEN is not set. Run:  source $ENV_FILE"
}

lab_home_init() {
  umask 077
  mkdir -p "$APPROLE_DIR"
  chmod 700 "$VAULT_LAB_HOME" "$APPROLE_DIR"
}

# ── Compose ───────────────────────────────────────────────────────
compose() { ( cd "$COMPOSE_DIR" && "${COMPOSE_CMD[@]}" "$@" ); }

# ── Is the lab's own container already up? ────────────────────────
lab_container_running() {
  local cid
  cid="$(compose ps -q vault 2>/dev/null | head -1)"
  [[ -n "$cid" ]] || return 1
  [[ "$(docker inspect -f '{{.State.Running}}' "$cid" 2>/dev/null)" == "true" ]]
}

# ── Vault state ───────────────────────────────────────────────────
seal_status_json() { curl -sf "$VAULT_ADDR/v1/sys/seal-status" 2>/dev/null; }

wait_for_api() {
  local tries="${1:-45}" i
  for (( i = 1; i <= tries; i++ )); do
    seal_status_json >/dev/null && return 0
    sleep 1
  done
  return 1
}

vault_initialized() { seal_status_json | jq -e '.initialized == true' >/dev/null 2>&1; }
vault_sealed()      { seal_status_json | jq -e '.sealed      == true' >/dev/null 2>&1; }

# ── Redaction ─────────────────────────────────────────────────────
# Never print a full token or key. Eight characters is enough to correlate
# against an audit log and useless to an attacker.
fp() { printf '%.8s...' "$1"; }

# ── Port / conflicting-server checks ──────────────────────────────
port_in_use() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -ltn 2>/dev/null | awk '{print $4}' | grep -E "[:.]${port}\$" >/dev/null && return 0
  elif command -v netstat >/dev/null 2>&1; then
    netstat -ltn 2>/dev/null | awk '{print $4}' | grep -E "[:.]${port}\$" >/dev/null && return 0
  fi
  return 1
}

systemd_vault_running() {
  command -v systemctl >/dev/null 2>&1 || return 1
  systemctl is-active --quiet vault 2>/dev/null
}

# The hashicorp .deb installs AND starts a systemd Vault server on 8200.
# Ubuntu 24.04 on WSL2 has systemd enabled by default, so this WILL collide
# with the container unless it is disabled.
require_port_free() {
  local port="$1"
  port_in_use "$port" || return 0

  warn "port ${port} is already in use inside this distro:"
  if command -v ss >/dev/null 2>&1; then
    ss -ltnp 2>/dev/null | grep -E "[:.]${port}[[:space:]]" | sed 's/^/    /'
  fi
  if systemd_vault_running; then
    warn "That is the systemd 'vault' service, installed by the hashicorp .deb."
    warn "This lab runs Vault in Docker, so that server must not be running:"
    printf '\n      sudo systemctl disable --now vault\n      sudo systemctl mask vault\n\n'
  else
    warn "Stop whatever owns it, or set VAULT_LAB_ADDR to a free port and edit"
    warn "the port mapping in vault/docker-compose.yml to match."
  fi
  die "free port ${port} and re-run"
}

warn_inherited_addr() {
  [[ -n "${INHERITED_VAULT_ADDR:-}" ]] || return 0
  warn "your shell had VAULT_ADDR=${INHERITED_VAULT_ADDR} (probably from"
  warn "/etc/profile.d/vault.sh, shipped by the hashicorp .deb). Ignoring it;"
  warn "this lab uses ${VAULT_ADDR}."
}

# ══════════════════════════════════════════════════════════════════
# PHASE 2 — PostgreSQL + the Vault database secrets engine
# ══════════════════════════════════════════════════════════════════

# Compose reads .env from the directory holding the compose file, not from
# the repo root. Anything in here is consumed by vault/docker-compose.yml.
PG_ENV_FILE="$COMPOSE_DIR/.env"

PG_HOST_PORT="${POSTGRES_HOST_PORT:-15432}"
PG_DB="appdb"
PG_APP_OWNER="app_owner"
PG_VAULT_ROLE="vault_root"

# Vault-side names. Every later phase must reuse these strings verbatim —
# they appear in tf-policy.hcl, terraform/ and both verify scripts.
VAULT_DB_MOUNT="database"
VAULT_DB_CONNECTION="pg-appdb"
VAULT_DB_ROLE="terraform"
VAULT_DB_CREDS_PATH="${VAULT_DB_MOUNT}/creds/${VAULT_DB_ROLE}"

# ── vault/.env ────────────────────────────────────────────────────
# The PostgreSQL superuser password is used exactly once, by initdb, and is
# never used again: admin work goes over the container's local socket and
# application logins are dynamic roles. It still must not be a known constant,
# because the port is published — so it is generated, never committed, and
# never printed.
pg_env_init() {
  if [[ -s "$PG_ENV_FILE" ]] && grep -q '^POSTGRES_PASSWORD=' "$PG_ENV_FILE"; then
    return 0
  fi

  local pw
  if command -v openssl >/dev/null 2>&1; then
    pw="$(openssl rand -base64 24 | tr -d '\n/+=')"
  else
    pw="$(head -c 32 /dev/urandom | base64 | tr -d '\n/+=' | cut -c1-32)"
  fi

  ( umask 077
    {
      printf '# Generated by scripts/lib/common.sh :: pg_env_init at %s\n' "$(date -Is)"
      printf '# Read by vault/docker-compose.yml. Gitignored and hook-blocked.\n'
      printf '# Only initdb ever uses this value. Delete this file and the volume\n'
      printf '# together (docker compose --profile prod down -v) or not at all.\n'
      printf 'POSTGRES_PASSWORD=%s\n' "$pw"
    } > "$PG_ENV_FILE" )
  chmod 600 "$PG_ENV_FILE"
  pw=""

  ok "generated $PG_ENV_FILE (mode 0600) with a random Postgres superuser password"
}

# Sibling of lab_container_running() above, for the Phase 2 database.
pg_container_running() {
  local cid
  cid="$(compose ps -q postgres 2>/dev/null | head -1)"
  [[ -n "$cid" ]] || return 1
  [[ "$(docker inspect -f '{{.State.Running}}' "$cid" 2>/dev/null)" == "true" ]]
}

# ── Postgres state ────────────────────────────────────────────────
# All admin SQL travels on stdin over the container's local socket, which the
# official image's pg_hba trusts. Nothing reaches argv, so nothing reaches
# /proc/<pid>/cmdline or your shell history.
psql_root() { compose exec -T postgres psql -U postgres -v ON_ERROR_STOP=1 "$@"; }

pg_ready() { compose exec -T postgres pg_isready -U postgres -d postgres >/dev/null 2>&1; }

wait_for_pg() {
  local tries="${1:-45}" i
  for (( i = 1; i <= tries; i++ )); do
    pg_ready && return 0
    sleep 1
  done
  return 1
}

# Single scalar out of appdb. -tA = tuples only, unaligned. Only the leading and
# trailing whitespace is stripped: `tr -d [:space:]` also ate the spaces INSIDE
# the value, turning "name valid_until=..." into "namevalid_until=...".
pg_scalar() {
  compose exec -T postgres psql -U postgres -d "$PG_DB" -tA -c "$1" 2>/dev/null \
    | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | head -1
}

# ── Vault database secrets engine state ───────────────────────────
vault_db_mounted() {
  vault secrets list -format=json 2>/dev/null \
    | jq -e --arg m "${VAULT_DB_MOUNT}/" '.[$m].type == "database"' >/dev/null 2>&1
}

vault_db_connection_exists() {
  vault read -format=json "${VAULT_DB_MOUNT}/config/${VAULT_DB_CONNECTION}" >/dev/null 2>&1
}

vault_db_role_exists() {
  vault read -format=json "${VAULT_DB_MOUNT}/roles/${VAULT_DB_ROLE}" >/dev/null 2>&1
}

# ══════════════════════════════════════════════════════════════════
# PHASE 3 — Ansible
# ══════════════════════════════════════════════════════════════════

# Vault-side names. Reused verbatim by vault/ansible-policy.hcl,
# scripts/configure-phase3.sh, scripts/verify-phase3.sh and
# ansible/playbook.yml. Change one and you must change all four.
ANSIBLE_APPROLE="ansible"
VAULT_BECOME_KV="ansible/become"
VAULT_BECOME_PATH="secret/${VAULT_BECOME_KV}"
VAULT_BECOME_DATA_PATH="secret/data/${VAULT_BECOME_KV}"

# Target host. These mirror terraform/variables.tf defaults
# (ssh_target_name, ssh_target_user, ssh_target_port) and
# ansible/inventory/inventory.ini. Terraform owns the container; Phase 3
# only consumes it.
SSH_TARGET_CONTAINER="vault-lab-ssh-target"
SSH_TARGET_USER="deploy"
SSH_TARGET_ADDR="127.0.0.1"
SSH_TARGET_PORT="2222"

# Kept out of ~/.ssh so that resetting it after a container rebuild cannot
# damage your real known_hosts. ansible/ansible.cfg points ssh at this file.
LAB_KNOWN_HOSTS="$VAULT_LAB_HOME/known_hosts"

# Written as root by ansible/playbook.yml PLAY 2 using the become password
# from Vault. Its existence is the proof that the password worked.
PHASE3_STAMP="/etc/vault-lab-phase3.stamp"

# Sibling of lab_container_running() and pg_container_running(). The SSH
# target is created by Terraform, not by compose, so this inspects the
# container by name rather than going through `compose ps`.
ssh_target_running() {
  [[ "$(docker inspect -f '{{.State.Running}}' "$SSH_TARGET_CONTAINER" 2>/dev/null)" == "true" ]]
}

# Run a command inside the SSH target as root, stdin-safe.
target_exec() { docker exec -i "$SSH_TARGET_CONTAINER" "$@"; }

# Same, but as the unprivileged deploy account. `docker exec -u`, NOT `su`:
# Alpine's `su` is a BusyBox applet whose option set differs from shadow's,
# so `su -s /bin/sh deploy -c ...` is not portable between them. Letting
# docker pick the uid sidesteps the question.
target_exec_user() { docker exec -i -u "$SSH_TARGET_USER" "$SSH_TARGET_CONTAINER" "$@"; }

become_secret_exists() { vault kv get -format=json "$VAULT_BECOME_PATH" >/dev/null 2>&1; }

# ══════════════════════════════════════════════════════════════════
# PHASE 4.1 - rotating the become password
# ══════════════════════════════════════════════════════════════════

# ── reading version state WITHOUT reading the value ───────────────
# secret/metadata/<p> returns created_time, current_version and the
# deletion state, and no secret value at all. Both tf-policy and
# ansible-policy already carry read on their metadata paths for exactly
# this reason: a consumer can detect that a rotation happened without
# being granted the credential itself.
kv_version() {
  vault kv metadata get -format=json "$1" 2>/dev/null | jq -r '.data.current_version // empty'
}

# "true", "false", or "absent" - three states, not two. "absent" means
# the version is not in the history at all. A rotation script that reads
# "absent" as "destroyed" will report a window it never closed, and one
# that reads it as "false" will promise a fallback that is not there.
#
# `has` rather than jq's `//`: the alternative operator treats false the
# same as null, so `.destroyed // "absent"` reports a LIVE version as
# absent. That is the kind of bug that only shows up during an incident.
kv_version_destroyed() {
  vault kv metadata get -format=json "$1" 2>/dev/null \
    | jq -r --arg v "$2" '.data.versions | if has($v) then (.[$v].destroyed | tostring) else "absent" end'
}

# ── a label for values that must never be printed ─────────────────
# 16 hex characters of sha256, read from STDIN. Enough to tell two
# values apart in a before/after table, useless for recovering either.
# The become password's hash and the target's /etc/shadow field both go
# through this, so the two can be COMPARED without either appearing on
# screen or in a screenshot.
digest16() { sha256sum | cut -c1-16; }

# ── has the target been reset underneath the measurement? ─────────
# The image's init script runs on EVERY container start: it re-appends
# the NOPASSWD sudoers line AND overwrites the deploy password with a
# random 8-character value nobody holds. A before/after comparison that
# straddles an unnoticed start is measuring the start, not the rotation.
#
# StartedAt, NOT RestartCount. Observed on this lab: a daemon-level
# restart - Docker Desktop or WSL coming back, with the container's
# `restart: unless-stopped` policy bringing it up - leaves RestartCount
# at 0 while StartedAt moves. RestartCount only counts restarts the
# daemon itself performed on a running container. Checking it would have
# reported "no drift" through the exact event that caused the drift.
target_started_at() { docker inspect -f '{{.State.StartedAt}}' "$SSH_TARGET_CONTAINER" 2>/dev/null; }

# The crypt field for the deploy account. No caller prints it; it goes
# straight into digest16.
target_shadow_field() {
  target_exec sh -c "grep '^${SSH_TARGET_USER}:' /etc/shadow 2>/dev/null | cut -d: -f2" 2>/dev/null \
    | tr -d '\r\n'
}

# When PLAY 2 last completed on the container running NOW. /etc lives in
# the container layer and survives a start, so the stamp outlives the
# state it describes. Comparing it against target_started_at is what
# turns an artefact into evidence: an artefact proving something happened
# once is not proof that it is still true.
target_stamp_configured_at() {
  target_exec sh -c "sed -n 's/^configured_at *= *//p' $PHASE3_STAMP" 2>/dev/null | tr -d '\r\n'
}

# ── the audit log ─────────────────────────────────────────────────
# vault-logs is a named volume, never bind-mounted into the repo, so
# reading it means going through the container. Enabled by configure.sh
# step 1, before the first secret was ever written.
audit_tail() {
  compose exec -T vault sh -c "tail -n ${1:-2000} /vault/logs/audit.log" 2>/dev/null
}

# ══════════════════════════════════════════════════════════════════
# PHASE 4.2 - the SSH keypair, and closing the window
# ══════════════════════════════════════════════════════════════════

# ── Vault-side names ──────────────────────────────────────────────
# Reused verbatim by scripts/rotate-and-verify.sh, scripts/verify-phase4.sh
# and scripts/strand-demo.sh. They already appear as literals in
# vault/tf-policy.hcl, vault/ansible-policy.hcl, scripts/configure.sh and
# terraform/deny-demo/main.tf; these constants exist so the SHELL side has
# one spelling, not four.
VAULT_SSH_PRIV_PATH="secret/ssh/deploy"
VAULT_SSH_PRIV_DATA_PATH="secret/data/ssh/deploy"
VAULT_SSH_PUB_PATH="secret/ssh/deploy-pub"
VAULT_SSH_PUB_DATA_PATH="secret/data/ssh/deploy-pub"

# The STATIC database secret. Not database/creds/terraform, which is
# dynamic and rotates itself. This one is consumed by exactly one thing -
# terraform/insecure-demo, the deliberate leak - and it is not separable
# from the keypair, because configure.sh --rotate rewrites both in one
# call and has no flag to do only one.
VAULT_DB_STATIC_PATH="secret/db/creds"

# ── fingerprints, from PUBLIC key material only ───────────────────
# Reads an OpenSSH PUBLIC key from stdin and prints its SHA256
# fingerprint. Nothing else. The whole reason this lab splits the keypair
# across two Vault paths is so that the half that gets handled casually is
# the half that is published to the world by design.
#
# DO NOT feed this the private_key field. It would work - ssh-keygen -l
# accepts a private key - and it would put key material on a pipe inside a
# script whose output is screenshotted. Compare public halves; the private
# half is proven by the SSH login in verify-phase3.sh CHECK 5.
ssh_fingerprint_of() {
  local pub
  pub="$(cat)"
  [[ -n "$pub" ]] || return 0
  printf '%s\n' "$pub" | ssh-keygen -lf /dev/stdin 2>/dev/null | awk '{print $2}'
}

# The fingerprint of the public_key field stored at a KV path. Works for
# both secret/ssh/deploy (which stores private_key AND public_key) and
# secret/ssh/deploy-pub (which stores only public_key), so the two can be
# compared without either side reading the private half.
vault_pub_fingerprint() {
  vault kv get -field=public_key "$1" 2>/dev/null | ssh_fingerprint_of
}

# ── did Terraform REPLACE the container, or just update it? ───────
# Identity, not a timestamp. StartedAt moves on a restart too, and a
# restart and a replacement need opposite responses: a restart is repaired
# by re-running the play, a replacement additionally invalidates the host
# key and needs ssh-keygen -R. A container ID changes ONLY on replacement.
target_container_id() { docker inspect -f '{{.Id}}' "$SSH_TARGET_CONTAINER" 2>/dev/null; }

# The public key Terraform actually pushed, read back out of the running
# container's environment. This is the far end of the wire that starts at
# secret/ssh/deploy-pub and passes through docker_container.env, so
# comparing it against Vault proves the push ARRIVED rather than that the
# apply exited 0.
#
# It is also the reason USER_PASSWORD is not in that list: everything here
# is visible to anyone in the docker group and is written to
# terraform.tfstate. A public key belongs here. A password does not.
target_public_key_env() {
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$SSH_TARGET_CONTAINER" 2>/dev/null \
    | sed -n 's/^PUBLIC_KEY=//p' | head -1
}

# What sshd will actually accept. The env var above is what Terraform
# asked for; this is what the image's init script did with it. They can
# differ - that is exactly the failure mode a rotation introduces - and
# the path is a property of the IMAGE, so both candidates are tried and a
# miss is reported softly rather than failed.
target_authorized_keys() {
  target_exec sh -c \
    "cat /config/.ssh/authorized_keys 2>/dev/null; cat /home/${SSH_TARGET_USER}/.ssh/authorized_keys 2>/dev/null" \
    2>/dev/null
}

# Any field of /etc/vault-lab-phase3.stamp. target_stamp_configured_at
# keeps its own 4.1 helper because docs and check numbers cite it; this is
# the general form, used for deploy_public_key.
target_stamp_field() {
  target_exec sh -c "sed -n 's/^$1 *= *//p' $PHASE3_STAMP" 2>/dev/null | tr -d '\r\n'
}

# ── who holds a COPY of the become password? ──────────────────────
# Closing a rotation window destroys version N-1 irreversibly, so the
# question "is every consumer on N?" has to be answered by MEASUREMENT,
# and the first half of a measurement is knowing what to measure. The
# inventory is the authority: a host in ssh_targets holds a copy of the
# become password in its own /etc/shadow.
#
# Prints nothing if ansible-inventory is unavailable or the group is
# empty. A caller that gets nothing back must NOT assume "no consumers" -
# it must assume "unknown", and refuse to destroy. See the --close-window
# path in scripts/rotate-and-verify.sh.
become_consumer_hosts() {
  local inv="$REPO_ROOT/ansible/inventory/inventory.ini"
  command -v ansible-inventory >/dev/null 2>&1 || return 0
  [[ -f "$inv" ]] || return 0
  ansible-inventory -i "$inv" --list 2>/dev/null \
    | jq -r '.ssh_targets.hosts[]? // empty' 2>/dev/null
}

# ==================================================================
# PHASE 4.3 - the operator identity, and an audit device you cannot list
# ==================================================================

# -- Vault-side names ----------------------------------------------
# Reused verbatim by scripts/configure-operator.sh, scripts/operator-env.sh
# and scripts/verify-phase4.sh. The policy NAME and the policy FILE are
# separate constants because one is a Vault object and the other is a
# path in this repo, and conflating them is how a policy gets applied
# from a file nobody edited.
OPERATOR_USERPASS_USER="${VAULT_OPERATOR_USER:-operator}"
OPERATOR_POLICY="operator-policy"
# Overridable, and not only for tidiness: patch-43-verify-all.sh proves
# the new static check FAILS on a deliberately widened policy by pointing
# this at a temporary copy. A check that has never been seen to fail is
# not known to work, and an unconditional assignment here would make that
# negative test impossible.
OPERATOR_POLICY_FILE="${OPERATOR_POLICY_FILE:-$REPO_ROOT/vault/operator-policy.hcl}"

# The audit device's mount name, without the trailing slash. `vault audit
# list` shows it as "file/"; every sys/audit-hash/<device> call wants
# "file". One spelling, not three.
AUDIT_DEVICE="file"

# -- one HCL parser, two consumers ---------------------------------
# Emits <path><TAB><cap,cap,...>, one line per path block, in file order.
# scripts/configure-operator.sh --probe and scripts/verify-phase4.sh
# CHECK 7 both build their tables from this, so a table can never
# describe a policy file it did not read.
#
# It is deliberately not a general HCL parser. It handles the one shape
# this repo writes - `path "x" {` on its own line, `capabilities = [...]`
# on its own line - and prints nothing for anything else, which shows up
# immediately as a path count that disagrees with `grep -c "^path "`.
policy_file_paths() {
  awk '
    /^path "/ {
      p = $0
      sub(/^path "/, "", p)
      sub(/".*$/,   "", p)
      next
    }
    /capabilities[[:space:]]*=/ {
      if (p == "") next
      c = $0
      sub(/^[^[]*\[/, "", c)
      sub(/\].*$/,    "", c)
      gsub(/[" ]/,    "", c)
      printf "%s\t%s\n", p, c
      p = ""
    }
  ' "$1"
}

# -- the deliberate holes ------------------------------------------
# HARDCODED, and NOT derived from vault/operator-policy.hcl. A list
# derived from the policy file could never catch the policy file granting
# one of these - it would simply grow a row and keep passing. This is the
# independent assertion.
#
# Every entry is a capability the operator identity is deliberately
# without, and each one is argued in the DELIBERATELY ABSENT block at the
# end of vault/operator-policy.hcl. Two consumers assert this same list:
# scripts/configure-operator.sh --probe and scripts/verify-phase4.sh
# CHECK 7.
operator_must_deny() {
  cat <<'DENY'
sys/audit
sys/audit/file
sys/audit-hash/file
auth/token/create
sys/seal
sys/mounts/secret
sys/auth/approle
auth/userpass/users/operator
sys/policies/acl/some-policy-that-does-not-exist
secret/data/some/path/that/does/not/exist
secret/destroy/ssh/deploy
database/creds/terraform
DENY
}

# -- is the audit device ALIVE? ------------------------------------
# `vault audit list` needs sudo on sys/audit, and 4.3 refuses to grant
# that - sudo there also carries `delete sys/audit/file`, which turns the
# device off. So this asks a better question than "is it listed":
#
#   1. take a timestamp
#   2. make one harmless authenticated request
#   3. look for an entry NEWER than that timestamp
#
# A device that is enabled but not writing passes `vault audit list` and
# fails this. auth/token/lookup-self is used because it always exists,
# always succeeds with any valid token, and reads nothing.
#
# Second-granularity UTC, taken BEFORE the request, so the request's own
# entry is always >= the marker. Vault's .time is RFC3339 in the same
# lexical order, and the container shares the host clock.
#
#   0  a new entry appeared: the device is enabled AND writing
#   1  no new entry: the device is not writing, or the log is unreadable
#   2  the probe request itself failed - no token, sealed, or no API
audit_device_live() {
  local marker hit
  marker="$(date -u +%Y-%m-%dT%H:%M:%S)"
  vault token lookup >/dev/null 2>&1 || return 2
  sleep 1
  hit="$(audit_tail 60 \
         | jq -r --arg t "$marker" \
             'select(.request.path=="auth/token/lookup-self" and .time >= $t) | .time' \
             2>/dev/null | tail -n 1)"
  [[ -n "$hit" ]]
}
