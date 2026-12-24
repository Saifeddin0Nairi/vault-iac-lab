#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# tools/install-tools.sh
#
# Installs the exact tool versions of the internship report (Table 4.1)
# into ~/.local/bin, for this user only. It never asks for a password.
#
#   - each download is compared with a SHA-256 written in this file;
#     if it does not match, nothing is installed and the script stops
#   - a tool that is already there at the right version is left alone
#
# GitHub Actions and the lab's own machine both run this file, so they
# test and use the same binaries.
#
# Needs these Ubuntu 24.04 packages:
#   git make jq curl unzip xz-utils openssl openssh-client python3-venv pipx
# ══════════════════════════════════════════════════════════════════
set -euo pipefail

TERRAFORM_VERSION="1.15.8"
TERRAFORM_SHA256="d25ce7b6902013ad905db3d2eab0be4cd905887fe88b81a6171b8d5503c31f3d"
VAULT_VERSION="2.0.4"
VAULT_SHA256="7429e7d85f8ef29df063701c49420f7984a0ae2c8511c026cc75edfbbb2df387"
GITLEAKS_VERSION="8.30.1"
GITLEAKS_SHA256="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
SHELLCHECK_VERSION="0.10.0"
SHELLCHECK_SHA256="6c881ab0698e4e6ea235245f22832860544f17ba386442fe7e9d629f8cbedf87"

ANSIBLE_CORE_VERSION="2.21.2"
HVAC_VERSION="2.4.0"
# cryptography is a dependency of ansible-core. From version 47 it prints a
# deprecation warning in every Ansible run, which hides the lines that matter.
CRYPTOGRAPHY_VERSION="46.0.7"
PRE_COMMIT_VERSION="4.7.0"

BIN="$HOME/.local/bin"

say() { printf '[*] %s\n' "$*"; }
ok()  { printf '[+] %s\n' "$*"; }
die() { printf '[x] %s\n' "$*" >&2; exit 1; }

[[ "$(uname -s)-$(uname -m)" == "Linux-x86_64" ]] || die "these downloads are for Linux on x86-64"
missing=()
for c in curl unzip tar xz sha256sum python3 pipx; do
  command -v "$c" >/dev/null 2>&1 || missing+=("$c")
done
(( ${#missing[@]} == 0 )) || die "missing: ${missing[*]} (install the Ubuntu packages named at the top of this file)"

mkdir -p "$BIN"
export PATH="$BIN:$PATH"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# download <url> <sha256> <file>
download() {
  curl -fsSL --proto '=https' --retry 3 --retry-delay 2 -o "$TMP/$3" "$1" || die "could not download $1"
  printf '%s  %s\n' "$2" "$TMP/$3" | sha256sum --check --status \
    || die "checksum mismatch for $1. Nothing was installed from it."
}

# current <command> : the version of a tool already in $BIN, or nothing
current() {
  [[ -x "$BIN/$1" ]] || return 0
  case "$1" in
    terraform)  "$BIN/terraform" version 2>/dev/null | sed -n '1s/^Terraform v//p' ;;
    vault)      "$BIN/vault" version 2>/dev/null | awk '{sub(/^v/,"",$2); print $2}' ;;
    gitleaks)   "$BIN/gitleaks" version 2>/dev/null ;;
    shellcheck) "$BIN/shellcheck" --version 2>/dev/null | awk '/^version:/{print $2}' ;;
    ansible)    "$BIN/ansible" --version 2>/dev/null | sed -nE '1s/^ansible \[core ([0-9.]+)\].*/\1/p' ;;
    pre-commit) "$BIN/pre-commit" --version 2>/dev/null | awk '{print $2}' ;;
  esac
}

# needs <command> <version> : false, with a line, when it is already installed
needs() {
  if [[ "$(current "$1" || true)" == "$2" ]]; then ok "$1 $2 is already installed"; return 1; fi
  say "installing $1 $2"
}

if needs terraform "$TERRAFORM_VERSION"; then
  download "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" \
           "$TERRAFORM_SHA256" terraform.zip
  unzip -qo "$TMP/terraform.zip" terraform -d "$BIN"
fi

if needs vault "$VAULT_VERSION"; then
  download "https://releases.hashicorp.com/vault/${VAULT_VERSION}/vault_${VAULT_VERSION}_linux_amd64.zip" \
           "$VAULT_SHA256" vault.zip
  unzip -qo "$TMP/vault.zip" vault -d "$BIN"
fi

if needs gitleaks "$GITLEAKS_VERSION"; then
  download "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
           "$GITLEAKS_SHA256" gitleaks.tar.gz
  tar -xzf "$TMP/gitleaks.tar.gz" -C "$BIN" gitleaks
fi

if needs shellcheck "$SHELLCHECK_VERSION"; then
  download "https://github.com/koalaman/shellcheck/releases/download/v${SHELLCHECK_VERSION}/shellcheck-v${SHELLCHECK_VERSION}.linux.x86_64.tar.xz" \
           "$SHELLCHECK_SHA256" shellcheck.tar.xz
  tar -xJf "$TMP/shellcheck.tar.xz" -C "$BIN" --strip-components=1 "shellcheck-v${SHELLCHECK_VERSION}/shellcheck"
fi

# pipx gives each Python program its own environment. hvac must live in the
# same one as ansible-core, because Ansible imports it.
export PIPX_HOME="$HOME/.local/share/pipx" PIPX_BIN_DIR="$BIN" PIPX_MAN_DIR="$HOME/.local/share/man"
if needs ansible "$ANSIBLE_CORE_VERSION"; then
  pipx install --force "ansible-core==${ANSIBLE_CORE_VERSION}" >/dev/null
fi
pipx inject --force ansible-core "hvac==${HVAC_VERSION}" "cryptography==${CRYPTOGRAPHY_VERSION}" >/dev/null
if needs pre-commit "$PRE_COMMIT_VERSION"; then
  pipx install --force "pre-commit==${PRE_COMMIT_VERSION}" >/dev/null
fi

# ── the result, compared with what was asked for ──────────────────
printf '\n  %-14s %-10s %s\n' "tool" "wanted" "installed"
rc=0
row() {
  printf '  %-14s %-10s %s\n' "$1" "$2" "${3:-missing}"
  [[ "$2" == "${3:-}" ]] || rc=1
}
row terraform    "$TERRAFORM_VERSION"    "$(current terraform)"
row vault        "$VAULT_VERSION"        "$(current vault)"
row ansible-core "$ANSIBLE_CORE_VERSION" "$(current ansible)"
row hvac         "$HVAC_VERSION" \
  "$("$PIPX_HOME/venvs/ansible-core/bin/python" -c 'import importlib.metadata as m; print(m.version("hvac"))' 2>/dev/null || true)"
row gitleaks     "$GITLEAKS_VERSION"     "$(current gitleaks)"
row shellcheck   "$SHELLCHECK_VERSION"   "$(current shellcheck)"
row pre-commit   "$PRE_COMMIT_VERSION"   "$(current pre-commit)"
printf '\n'
(( rc == 0 )) || die "at least one tool is not at the wanted version"
ok "all tools are at the report's versions, in $BIN"
