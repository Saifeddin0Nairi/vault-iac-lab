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
