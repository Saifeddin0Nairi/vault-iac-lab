#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/00-install-prereqs.sh
#
# Installs everything bootstrap.sh needs, on Debian/Ubuntu (WSL2).
# Fully idempotent and NON-INTERACTIVE — safe to re-run any number of
# times. It will never stop and ask you a question.
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

KEYRING="/usr/share/keyrings/hashicorp-archive-keyring.gpg"
APT_LIST="/etc/apt/sources.list.d/hashicorp.list"

say() { printf '[*] %s\n' "$*"; }
ok()  { printf '[+] %s\n' "$*"; }
die() { printf '[x] %s\n' "$*" >&2; exit 1; }

[[ -r /etc/debian_version ]] || die "this script targets Debian/Ubuntu. Install jq, curl, gnupg, openssh-client and the Vault CLI by hand."

# ── base packages ─────────────────────────────────────────────────
say "installing base packages"
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    jq curl wget gnupg lsb-release ca-certificates openssh-client coreutils
ok "jq $(jq --version), curl, gnupg, ssh-keygen present"

# ── Vault CLI ─────────────────────────────────────────────────────
if command -v vault >/dev/null 2>&1; then
  ok "vault CLI already installed: $(vault version | awk '{print $2}')"
else
  say "adding the HashiCorp apt repository"
  sudo install -m 0755 -d /usr/share/keyrings

  # --batch --yes is load-bearing. Without them, gpg PROMPTS when the keyring
  # already exists ("File exists. Overwrite? (y/N)") — and because stdin is the
  # pipe from wget, your keystroke never reaches the prompt. gpg then falls
  # through to "Enter new filename:" and the command hangs forever.
  wget -qO- https://apt.releases.hashicorp.com/gpg \
    | sudo gpg --batch --yes --dearmor -o "$KEYRING"
  sudo chmod 0644 "$KEYRING"

  printf 'deb [signed-by=%s] https://apt.releases.hashicorp.com %s main\n' \
      "$KEYRING" "$(lsb_release -cs)" | sudo tee "$APT_LIST" >/dev/null

  sudo apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq vault
  ok "vault CLI installed: $(vault version | awk '{print $2}')"
fi

# ── neutralise the packaged Vault SERVER ──────────────────────────
# The hashicorp .deb does not just install the CLI: it installs a systemd unit
# and STARTS a Vault server on 127.0.0.1:8200 with its own self-signed TLS.
# Ubuntu 24.04 on WSL2 ships systemd enabled, so that server will take the port
# this lab's container needs. It also drops /etc/profile.d/vault.sh, which sets
# VAULT_ADDR=https://127.0.0.1:8200 in every new shell.
if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files 2>/dev/null | grep '^vault\.service' >/dev/null; then
  if systemctl is-active --quiet vault 2>/dev/null || systemctl is-enabled --quiet vault 2>/dev/null; then
    say "disabling the packaged systemd Vault server (this lab runs Vault in Docker)"
    sudo systemctl disable --now vault >/dev/null 2>&1 || true
    sudo systemctl mask vault        >/dev/null 2>&1 || true
    ok "vault.service stopped, disabled and masked"
  else
    ok "packaged vault.service present but not running"
  fi
fi

if [[ -n "${VAULT_ADDR:-}" && "$VAULT_ADDR" != "http://127.0.0.1:8200" ]]; then
  printf '[!] your shell has VAULT_ADDR=%s (from /etc/profile.d/vault.sh).\n' "$VAULT_ADDR"
  printf '    The scripts override it internally, so you can ignore it.\n'
fi

# ── port check ────────────────────────────────────────────────────
if ss -ltn 2>/dev/null | awk '{print $4}' | grep -E '[:.]8200$' >/dev/null; then
  printf '[!] something is still listening on port 8200:\n'
  ss -ltnp 2>/dev/null | grep -E '[:.]8200[[:space:]]' | sed 's/^/    /'
  die "free port 8200 before running bootstrap.sh"
fi
ok "port 8200 is free"

# ── Docker ────────────────────────────────────────────────────────
if ! command -v docker >/dev/null 2>&1; then
  die "docker CLI not found in this distro. Docker Desktop -> Settings -> Resources -> WSL Integration -> enable Ubuntu, then Apply & Restart and open a NEW shell."
fi
if ! docker info >/dev/null 2>&1; then
  die "docker CLI found but the daemon is unreachable. Start Docker Desktop, then open a NEW shell."
fi
ok "docker $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo present) reachable"

printf '\n'
ok "prerequisites satisfied — next:  ./scripts/bootstrap.sh --auto-unseal"
