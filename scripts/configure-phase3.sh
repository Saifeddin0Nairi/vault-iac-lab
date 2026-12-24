#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/configure-phase3.sh
#
# The Phase 3 secret, created by the OPERATOR, never by Ansible.
#
#   1. secret/ansible/become   the sudo password for the deploy user on the
#                              target, plus the sha512-crypt hash Ansible
#                              will hand to chpasswd, plus its fixed salt
#   2. policies                ansible-policy re-applied with the two
#                              PHASE 3 paths; tf-policy re-applied unchanged
#                              so both stay in sync with the files on disk
#
# WHY NOT FROM ANSIBLE. Writing this secret needs `create`/`update` on
# secret/data/ansible/become. Granting that to ansible-policy would let a
# compromised Ansible run OVERWRITE its own sudo password — which is the
# ability to lock the operator out, or to set a password it already knows
# on a host it does not yet control. Ansible gets `read` and nothing else.
# Provisioning a credential and consuming it are different privileges and
# they belong to different identities.
#
# WHY THE HASH IS COMPUTED HERE. ansible.builtin.user needs a pre-hashed
# password. Hashing inside the play with password_hash() would need a
# random salt, which changes on every run, which makes the task report
# `changed` forever — and on Python 3.13+ the filter also needs passlib,
# because the stdlib crypt module was removed. Hashing once here with a
# stored salt makes the play idempotent and the controller dependency-free.
#
# Idempotent: an existing secret is NOT overwritten unless --rotate.
#
# Requires: source ~/.vault-lab/env.sh
# ══════════════════════════════════════════════════════════════════
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

ROTATE=0

usage() {
  cat <<'USAGE'
configure-phase3.sh — the become password Ansible reads at runtime.

  ./scripts/configure-phase3.sh            create it if missing
  ./scripts/configure-phase3.sh --rotate   write a NEW version
  ./scripts/configure-phase3.sh --help

After --rotate the target host still has the OLD password until you re-run
the playbook. That is the correct order: Vault first, hosts second.

Requires an authenticated session:  source ~/.vault-lab/env.sh
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rotate)  ROTATE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)         die "unknown argument: $1  (try --help)" ;;
  esac
done

# ── preflight ─────────────────────────────────────────────────────
step_preflight() {
  log "Preflight"
  require_cmd vault jq openssl
  require_token
  lab_home_init

  # Same fail-fast block as configure-phase2.sh and verify-phase2.sh.
  # A sealed Vault answers 503 to everything, which otherwise appears as a
  # wall of confusing API errors instead of one actionable line.
  if ! seal_status_json >/dev/null 2>&1; then
    warn "no Vault API at $VAULT_ADDR — the container is not running."
    die  "start it:  ./scripts/bootstrap.sh --auto-unseal"
  fi
  if vault_sealed; then
    warn "Vault is SEALED. This is normal after a restart — the file backend"
    warn "persists the encrypted data but never the master key."
    die  "unseal it:  ./scripts/bootstrap.sh --auto-unseal  &&  source $ENV_FILE"
  fi

  vault secrets list -format=json | jq -e '."secret/".options.version == "2"' >/dev/null 2>&1 \
    || die "KV v2 is not mounted at secret/. Run: ./scripts/configure.sh"

  warn_inherited_addr
  ok "operator token present, Vault unsealed, KV v2 mounted"
}

# ── 1. the become secret ──────────────────────────────────────────
secret_version() { vault kv metadata get -format=json "$1" | jq -r '.data.current_version'; }

write_become_secret() {
  local pw salt hash payload readback

  # 32 alphanumeric characters. Restricted to [A-Za-z0-9] on purpose: the
  # value is embedded in a JSON document built by printf below, and an
  # unescaped quote or backslash would produce a silently truncated secret.
  pw="$(openssl rand -base64 48   | tr -dc 'A-Za-z0-9' | cut -c1-32)"

  # sha512-crypt accepts at most 16 salt characters. The salt is NOT a
  # secret — it is stored in /etc/shadow in the clear on every Linux box in
  # the world. It is kept in Vault next to the password so that the hash is
  # reproducible, which is what makes the Ansible task idempotent.
  salt="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-16)"

  [[ ${#pw} -eq 32 && ${#salt} -eq 16 ]] \
    || die "openssl produced a short password or salt — re-run"

  # -stdin, not a positional argument: `openssl passwd -6 <password>` would
  # put the cleartext into argv, and /proc/<pid>/cmdline is mode 0444 —
  # readable by every local user. threat-model row 4.
  hash="$(printf '%s' "$pw" | openssl passwd -6 -salt "$salt" -stdin)" \
    || die "openssl passwd -6 failed. Check: openssl version  (needs 1.1.1+)"
  # SC2016 is deliberate: '$6$' is the literal sha512-crypt algorithm marker,
  # not a variable. Expanding it would compare against an empty string.
  # shellcheck disable=SC2016
  [[ "$hash" == '$6$'* ]] || die "openssl did not produce a sha512-crypt hash: ${hash:0:4}..."

  # printf is a bash BUILTIN, so this JSON never becomes a process argument
  # and never reaches /proc/<pid>/cmdline. `vault write <path> -` reads the
  # whole payload from stdin — the same pattern configure-phase2.sh uses for
  # database/roles/terraform. Writing to secret/data/<p> is exactly what
  # `vault kv put secret/<p>` does underneath.
  payload="$(printf '{"data":{"username":"%s","password":"%s","password_hash":"%s","salt":"%s"}}' \
              "$SSH_TARGET_USER" "$pw" "$hash" "$salt")"

  printf '%s' "$payload" | vault write "$VAULT_BECOME_DATA_PATH" - >/dev/null \
    || die "could not write $VAULT_BECOME_PATH"

  # Prove the round trip before forgetting the local copy: a truncated JSON
  # write succeeds and produces a secret whose hash does not match its own
  # password, which then fails hours later as "sudo: incorrect password".
  readback="$(vault kv get -field=password_hash "$VAULT_BECOME_PATH" 2>/dev/null)" || readback=""
  [[ "$readback" == "$hash" ]] \
    || die "$VAULT_BECOME_PATH did not round-trip — stored hash differs from the one just computed"

  local check
  check="$(printf '%s' "$pw" | openssl passwd -6 -salt "$salt" -stdin)"
  [[ "$check" == "$readback" ]] \
    || die "the stored hash does not verify against the stored password"

  pw=""; payload=""; hash=""; check=""

  ok "$VAULT_BECOME_PATH -> version $(secret_version "$VAULT_BECOME_PATH")"
  ok "    fields: username, password, password_hash (\$6\$ sha512-crypt), salt"
  ok "    hash verified against the password before either left this script"
  log "    the cleartext existed in one shell variable and is gone. Vault is sole custodian."
}

step_become_secret() {
  if become_secret_exists && (( ! ROTATE )); then
    skip "$VAULT_BECOME_PATH exists at version $(secret_version "$VAULT_BECOME_PATH")  (--rotate to add a version)"
    return
  fi
  (( ROTATE )) && warn "rotating: the target host keeps the OLD password until you re-run 'make ansible-run'"
  write_become_secret
}

# ── 2. policies ───────────────────────────────────────────────────
step_policies() {
  local p f
  for p in tf-policy ansible-policy; do
    f="$REPO_ROOT/vault/${p}.hcl"
    [[ -f "$f" ]] || die "missing policy file: $f"
    vault policy write "$p" "$f" >/dev/null
    ok "policy re-applied: $p  ($(grep -c '^path ' "$f") paths)"
  done

  # Assert the live policy, not the file. A policy file that was edited but
  # never applied is the most common cause of "but I granted that path".
  if vault policy read ansible-policy 2>/dev/null | grep "$VAULT_BECOME_DATA_PATH" >/dev/null; then
    ok "the LIVE ansible-policy carries $VAULT_BECOME_DATA_PATH"
  else
    die "ansible-policy in Vault does not list $VAULT_BECOME_DATA_PATH — the write above did not take"
  fi

  if vault policy read tf-policy 2>/dev/null | grep "$VAULT_BECOME_DATA_PATH" >/dev/null; then
    die "tf-policy GRANTS the become password. That breaks the Phase 3 must-fail. Remove it from vault/tf-policy.hcl."
  fi
  ok "tf-policy does NOT list $VAULT_BECOME_DATA_PATH — the deny-demo will still deny"

  warn "tokens minted BEFORE this point still carry the old policy. Phase 3 paths"
  warn "only appear in tokens issued from now on — source ./scripts/ansible-approle-env.sh again."
}

# ── 3. advisory ───────────────────────────────────────────────────
step_target_advice() {
  if ! command -v docker >/dev/null 2>&1; then
    warn "docker not on PATH — cannot check whether the target host exists"
    return
  fi
  if ssh_target_running; then
    ok "target container $SSH_TARGET_CONTAINER is running on ${SSH_TARGET_ADDR}:${SSH_TARGET_PORT}"
  else
    warn "target container $SSH_TARGET_CONTAINER is NOT running. Phase 3 has nothing to configure."
    warn "Terraform owns it:  make tf-plan && make tf-apply"
  fi
}

main() {
  banner "Phase 3 — configure"

  step_preflight
  step_become_secret
  step_policies
  step_target_advice

  printf '\n'
  banner "Configured"
  printf '  Install the Ansible side, once:\n\n'
  printf '    make ansible-deps\n\n'
  printf '  Then run it (the helper mints ONE single-use SecretID per run):\n\n'
  printf '    source ./scripts/ansible-approle-env.sh\n'
  printf '    make ansible-run\n\n'
  printf '  Then:  ./scripts/verify-phase3.sh\n\n'
}

main "$@"
