#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/verify-all.sh — THE single gate.
#
# One command that answers "is the whole lab correct right now".
# Exits 0 only if every section passes. Nothing here is cosmetic:
# each check either proves something or fails.
#
#   A  toolchain          versions and binaries this repo depends on
#   B  repo integrity     files present, executable, parseable, formatted
#   C  runtime state      Vault unsealed, Postgres up, engines configured
#   D  terraform validate all three root modules
#   E  PHASE 1            delegates to verify-phase1.sh   (CHECK 3 must fail)
#   F  PHASE 2            delegates to verify-phase2.sh   (CHECK 4 must fail)
#   G  git hygiene        no secret ever entered the index
#
# Usage:
#   ./scripts/verify-all.sh            everything (needs Docker + a Vault token)
#   ./scripts/verify-all.sh --static   A, B and G only — no Docker, no Vault.
#                                      Run this straight after merging Phase 2.
#   ./scripts/verify-all.sh --help
# ══════════════════════════════════════════════════════════════════
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

STATIC_ONLY=0
RC=0
PASSED=0
FAILED=0
SKIPPED=0
declare -a FAILURES=()

usage() {
  cat <<'USAGE'
verify-all.sh — one command, whole-lab verification.

  ./scripts/verify-all.sh            all seven sections
  ./scripts/verify-all.sh --static   sections A, B, G only (no Docker or Vault needed)
  ./scripts/verify-all.sh --help

Exit 0 means: files intact, Vault and Postgres healthy, Phase 1 green,
Phase 2 green, both must-fail denials still denied, nothing secret in git.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --static)  STATIC_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *)         die "unknown argument: $1  (try --help)" ;;
  esac
done

# ── reporting ─────────────────────────────────────────────────────
sec()  { printf '\n'; hr; printf '  %s\n' "$*"; hr; }
good() { printf '%s  PASS%s  %s\n' "$C_OK"   "$C_RESET" "$*"; PASSED=$((PASSED+1)); }
bad()  { printf '%s  FAIL%s  %s\n' "$C_ERR"  "$C_RESET" "$*"; FAILED=$((FAILED+1)); RC=1; FAILURES+=("$*"); }
soft() { printf '%s  SKIP%s  %s\n' "$C_WARN" "$C_RESET" "$*"; SKIPPED=$((SKIPPED+1)); }
note() { printf '        %s\n' "$*"; }

# have <cmd> — is it installed
have() { command -v "$1" >/dev/null 2>&1; }

# ver_ge <have> <min> — semver-ish comparison via sort -V
ver_ge() { printf '%s\n%s\n' "$2" "$1" | sort -V -C; }

# ══════════════════════════════════════════════════════════════════
# A — toolchain
# ══════════════════════════════════════════════════════════════════
section_toolchain() {
  sec "A — toolchain"

  local c
  for c in docker vault jq curl openssl ssh-keygen git tar; do
    if have "$c"; then good "$c present"; else bad "$c is MISSING — ./scripts/00-install-prereqs.sh"; fi
  done

  if docker compose version >/dev/null 2>&1; then
    good "docker compose v2 present  ($(docker compose version --short 2>/dev/null || echo '?'))"
  else
    bad "docker compose v2 not available — this repo does not use docker-compose v1"
  fi

  if have vault; then
    note "vault CLI $(vault version 2>/dev/null | awk '{print $2}')"
  fi

  # Terraform is the one hard version gate: 1.10 introduced ephemeral
  # resources, 1.11 write-only arguments. Below 1.11 the module refuses to
  # load, which is the correct failure but a confusing one if unexplained.
  if have terraform; then
    local tfv
    tfv="$(terraform version -json 2>/dev/null | jq -r '.terraform_version' 2>/dev/null)"
    [[ -z "$tfv" || "$tfv" == "null" ]] && tfv="$(terraform version 2>/dev/null | head -1 | sed 's/^Terraform v//')"
    if [[ -n "$tfv" ]] && ver_ge "$tfv" "1.11.0"; then
      good "terraform $tfv  (>= 1.11 required)"
    else
      bad "terraform ${tfv:-unknown} is too old — 1.11.0 or newer required"
    fi
  else
    bad "terraform is MISSING — sudo apt-get install -y terraform"
  fi

  for c in shellcheck gitleaks pre-commit; do
    if have "$c"; then good "$c present (optional)"; else soft "$c not installed — its checks below are skipped"; fi
  done
}

# ══════════════════════════════════════════════════════════════════
# B — repo integrity
# ══════════════════════════════════════════════════════════════════
EXPECTED_FILES=(
  ".env.example" ".gitattributes" ".gitignore" ".gitleaks.toml" ".pre-commit-config.yaml"
  "Makefile" "README.md"
  "docs/phase1-vault-approle.md" "docs/phase2-terraform-vault.md" "docs/threat-model.md"
  "scripts/00-install-prereqs.sh" "scripts/bootstrap.sh" "scripts/configure.sh"
  "scripts/configure-phase2.sh" "scripts/lib/common.sh" "scripts/teardown.sh"
  "scripts/tf-approle-env.sh" "scripts/verify-all.sh" "scripts/verify-phase1.sh"
  "scripts/verify-phase2.sh"
  "terraform/main.tf" "terraform/outputs.tf" "terraform/terraform.tfvars.example"
  "terraform/variables.tf" "terraform/versions.tf"
  "terraform/deny-demo/main.tf" "terraform/insecure-demo/main.tf"
  "vault/ansible-policy.hcl" "vault/config.hcl" "vault/docker-compose.yml"
  "vault/postgres-init.sql" "vault/tf-policy.hcl"
)

section_repo() {
  sec "B — repo integrity"

  local f missing=()
  for f in "${EXPECTED_FILES[@]}"; do
    [[ -f "$REPO_ROOT/$f" ]] || missing+=("$f")
  done
  if (( ${#missing[@]} == 0 )); then
    good "all ${#EXPECTED_FILES[@]} expected files present"
  else
    bad "${#missing[@]} file(s) missing — the Phase 2 merge is incomplete"
    printf '        %s\n' "${missing[@]}"
    note "re-extract: tar -xzf ~/vault-iac-lab-phase2.tar.gz -C \$HOME"
  fi

  local notexec=()
  for f in "$REPO_ROOT"/scripts/*.sh; do
    [[ -x "$f" ]] || notexec+=("${f#"$REPO_ROOT"/}")
  done
  if (( ${#notexec[@]} == 0 )); then
    good "every scripts/*.sh is executable"
  else
    bad "not executable: ${notexec[*]}  — fix: chmod +x scripts/*.sh"
  fi

  # A CRLF in a shebang line produces "bad interpreter: /usr/bin/env bash^M",
  # which is the single most confusing error in a Windows-to-WSL workflow.
  local crlf
  crlf="$(grep -rlU $'\r' \
            --include='*.sh' --include='*.tf' --include='*.hcl' \
            --include='*.yml' --include='*.yaml' --include='*.sql' \
            --include='Makefile' "$REPO_ROOT" 2>/dev/null | grep -v '/\.git/' || true)"
  if [[ -z "$crlf" ]]; then
    good "no CRLF line endings in any code file"
  else
    bad "CRLF found — these will fail with 'bad interpreter' or silent parse errors:"
    printf '%s\n' "$crlf"    | sed 's/^/        /'
    note "fix: sed -i 's/\\r\$//' <file>   (and check .gitattributes is in place)"
  fi

  if have bash; then
    local syntaxerr=()
    for f in "$REPO_ROOT"/scripts/*.sh "$REPO_ROOT"/scripts/lib/common.sh; do
      bash -n "$f" 2>/dev/null || syntaxerr+=("${f#"$REPO_ROOT"/}")
    done
    if (( ${#syntaxerr[@]} == 0 )); then good "bash -n clean on all scripts"
    else bad "bash syntax errors in: ${syntaxerr[*]}"; fi
  fi

  if have shellcheck; then
    if shellcheck -x -s bash "$REPO_ROOT"/scripts/*.sh "$REPO_ROOT"/scripts/lib/common.sh >/dev/null 2>&1; then
      good "shellcheck -x clean on all scripts"
    else
      bad "shellcheck reported problems — run: shellcheck -x scripts/*.sh scripts/lib/common.sh"
    fi
  else
    soft "shellcheck not installed"
  fi

  # Vault 2.0 treats a repeated path block as a hard parse error, and the
  # message it gives points at the wrong line.
  local p dup allclean=1
  for p in "$REPO_ROOT"/vault/*-policy.hcl; do
    dup="$(grep -h '^path ' "$p" 2>/dev/null | sort | uniq -d)"
    if [[ -n "$dup" ]]; then
      bad "duplicate path block(s) in ${p#"$REPO_ROOT"/}: $dup"
      allclean=0
    fi
  done
  (( allclean )) && good "no duplicate path blocks in either policy file"

  # The Phase 2 policy paths must actually be in the file on disk, not just
  # in the documentation.
  if grep -q 'database/creds/terraform' "$REPO_ROOT/vault/tf-policy.hcl" \
     && grep -q 'secret/data/ssh/deploy-pub' "$REPO_ROOT/vault/tf-policy.hcl" \
     && ! grep -qE '^path "secret/data/ssh/deploy"' "$REPO_ROOT/vault/tf-policy.hcl"; then
    good "tf-policy.hcl extends Phase 1 correctly and still denies the private key"
  else
    bad "tf-policy.hcl is wrong — it must grant database/creds/terraform and ssh/deploy-pub, and must NOT grant secret/data/ssh/deploy"
  fi

  if have terraform; then
    if terraform fmt -check -recursive "$REPO_ROOT/terraform" >/dev/null 2>&1; then
      good "terraform fmt -check clean"
    else
      bad "terraform files are not canonically formatted — run: terraform fmt -recursive terraform/"
      terraform fmt -check -recursive "$REPO_ROOT/terraform" 2>&1 | sed 's/^/        /'
    fi

    local m locks=1
    for m in terraform terraform/insecure-demo terraform/deny-demo; do
      [[ -f "$REPO_ROOT/$m/.terraform.lock.hcl" ]] || { locks=0; note "no lock file in $m"; }
    done
    if (( locks )); then good "provider lock files present in all three root modules"
    else bad "missing .terraform.lock.hcl — run: make tf-init"; fi
  fi

  if [[ -f "$REPO_ROOT/phase2-manifest.sha256" ]]; then
    local bad_count
    bad_count="$( (cd "$REPO_ROOT" && sha256sum -c phase2-manifest.sha256 2>/dev/null | grep -c ': FAILED' ) || true )"
    if [[ "$bad_count" == "0" ]]; then
      good "phase2-manifest.sha256: every shipped file byte-identical to what was delivered"
    else
      soft "$bad_count file(s) differ from the shipped manifest — expected if you have edited them since"
      note "see which: cd $REPO_ROOT && sha256sum -c phase2-manifest.sha256 | grep FAILED"
    fi
  else
    soft "phase2-manifest.sha256 not present — integrity of the merge unverified"
  fi
}

# ══════════════════════════════════════════════════════════════════
# C — runtime state
# ══════════════════════════════════════════════════════════════════
section_runtime() {
  sec "C — runtime state"

  if ! docker info >/dev/null 2>&1; then
    bad "cannot reach the Docker daemon — start Docker Desktop and enable WSL integration"
    return 1
  fi
  good "docker daemon reachable"

  warn_inherited_addr

  if lab_container_running; then good "vault container running"
  else bad "vault container is not running — make up"; return 1; fi

  if wait_for_api 10; then good "Vault API answering at $VAULT_ADDR"
  else bad "no response from $VAULT_ADDR — make logs"; return 1; fi

  if vault_sealed; then
    bad "Vault is SEALED — ./scripts/bootstrap.sh --auto-unseal"
    return 1
  fi
  good "Vault unsealed"

  if [[ -z "${VAULT_TOKEN:-}" ]]; then
    bad "VAULT_TOKEN not set — source $ENV_FILE"
    return 1
  fi
  local pol
  if pol="$(vault token lookup -format=json 2>/dev/null | jq -r '.data.policies | join(",")')" && [[ -n "$pol" ]]; then
    good "operator token valid  policies=[$pol]"
  else
    bad "VAULT_TOKEN is set but rejected — source $ENV_FILE again"
    return 1
  fi

  if pg_container_running && pg_ready; then
    good "postgres container running and accepting connections"
  else
    bad "postgres is not ready — ./scripts/configure-phase2.sh"
    return 1
  fi

  local s
  for s in secret/db/creds secret/ssh/deploy secret/ssh/deploy-pub; do
    if vault kv get -format=json "$s" >/dev/null 2>&1; then good "$s exists"
    else bad "$s is MISSING — ./scripts/configure.sh && ./scripts/configure-phase2.sh"; fi
  done

  # The two halves of the keypair must still be the same key. A rotation that
  # touched only one path is silent until Ansible cannot log in.
  local a b
  a="$(vault kv get -field=public_key secret/ssh/deploy     2>/dev/null)"
  b="$(vault kv get -field=public_key secret/ssh/deploy-pub 2>/dev/null)"
  if [[ -n "$a" && "$a" == "$b" ]]; then
    good "secret/ssh/deploy-pub matches the public half of secret/ssh/deploy"
  else
    bad "ssh/deploy and ssh/deploy-pub have DRIFTED — ./scripts/configure-phase2.sh repairs it"
  fi

  local r
  for r in terraform ansible; do
    if vault read -format=json "auth/approle/role/${r}" >/dev/null 2>&1; then good "AppRole '$r' exists"
    else bad "AppRole '$r' missing — ./scripts/configure.sh"; fi
  done

  if vault_db_mounted;        then good "database secrets engine mounted at ${VAULT_DB_MOUNT}/"
  else bad "database engine not mounted — ./scripts/configure-phase2.sh"; fi

  if vault_db_connection_exists; then good "connection ${VAULT_DB_MOUNT}/config/${VAULT_DB_CONNECTION} configured"
  else bad "connection missing — ./scripts/configure-phase2.sh"; fi

  if vault_db_role_exists; then
    local dttl
    dttl="$(vault read -format=json "${VAULT_DB_MOUNT}/roles/${VAULT_DB_ROLE}" 2>/dev/null | jq -r '.data.default_ttl')"
    if [[ "$dttl" == "3600" ]]; then good "role ${VAULT_DB_ROLE} exists, default_ttl=3600s (1h)"
    else bad "role ${VAULT_DB_ROLE} default_ttl is ${dttl}, expected 3600"; fi
  else
    bad "role ${VAULT_DB_MOUNT}/roles/${VAULT_DB_ROLE} missing — ./scripts/configure-phase2.sh"
  fi

  # Policy as Vault actually holds it, not as the file on disk claims.
  if vault policy read tf-policy 2>/dev/null | grep 'database/creds/terraform' >/dev/null; then
    good "the LIVE tf-policy in Vault carries the Phase 2 paths"
  else
    bad "the live tf-policy is stale — ./scripts/configure-phase2.sh re-applies it"
  fi

  if [[ -f "$COMPOSE_DIR/.env" ]]; then
    local mode
    mode="$(stat -c '%a' "$COMPOSE_DIR/.env" 2>/dev/null)"
    if [[ "$mode" == "600" ]]; then good "vault/.env mode 0600"
    else bad "vault/.env is mode ${mode}, must be 600 — chmod 600 vault/.env"; fi
  fi
  return 0
}

# ══════════════════════════════════════════════════════════════════
# D — terraform validate
# ══════════════════════════════════════════════════════════════════
section_terraform() {
  sec "D — terraform validate"

  have terraform || { soft "terraform not installed"; return; }

  local m
  for m in terraform terraform/insecure-demo terraform/deny-demo; do
    if [[ ! -d "$REPO_ROOT/$m/.terraform" ]]; then
      bad "$m is not initialised — make tf-init"
      continue
    fi
    if terraform -chdir="$REPO_ROOT/$m" validate >/dev/null 2>&1; then
      good "$m validates"
    else
      bad "$m FAILED validate:"
      terraform -chdir="$REPO_ROOT/$m" validate 2>&1 | sed 's/^/        /'
    fi
  done
}

# ══════════════════════════════════════════════════════════════════
# G — git hygiene
# ══════════════════════════════════════════════════════════════════
section_git() {
  sec "G — git hygiene"

  if ! git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    soft "not a git repository — the pre-commit gates are inactive"
    note "git init && make hooks"
    return
  fi

  # Anything matching these names must never be tracked, whatever .gitignore says.
  local tracked
  tracked="$(git -C "$REPO_ROOT" ls-files \
             | grep -E '(^|/)(init\.json|env\.sh|\.env|\.vault-token)$|\.role_id$|\.secret_id$|\.unseal$|terraform\.tfstate|audit\.log$' \
             || true)"
  if [[ -z "$tracked" ]]; then
    good "no key material, state file or .env is tracked by git"
  else
    bad "THESE ARE TRACKED IN GIT AND MUST NOT BE:"
    printf '%s\n' "$tracked" | sed 's/^/        /'
    note "git rm --cached <file>  then rotate anything that was exposed"
  fi

  if [[ -f "$REPO_ROOT/.git/hooks/pre-commit" ]]; then good "pre-commit hook installed"
  else soft "pre-commit hook not installed — make hooks"; fi

  if have gitleaks; then
    if gitleaks git --redact --no-banner "$REPO_ROOT" >/dev/null 2>&1; then
      good "gitleaks: no secret anywhere in the git history"
    else
      bad "gitleaks found something — run: make scan"
    fi
  else
    soft "gitleaks not installed — history unscanned"
  fi

  local dirty
  dirty="$(git -C "$REPO_ROOT" status --porcelain | wc -l)"
  if (( dirty == 0 )); then good "working tree clean"
  else soft "$dirty uncommitted change(s) — git status"; fi
}

# ══════════════════════════════════════════════════════════════════
main() {
  banner "vault-iac-lab — full verification"
  printf '  repo : %s\n' "$REPO_ROOT"
  printf '  vault: %s\n' "$VAULT_ADDR"
  printf '  mode : %s\n' "$( (( STATIC_ONLY )) && echo 'static only (A, B, G)' || echo 'full (A-G)' )"

  section_toolchain
  section_repo

  local runtime_ok=1
  if (( STATIC_ONLY )); then
    sec "C-F — runtime, terraform, Phase 1, Phase 2"
    soft "skipped (--static)"
  else
    section_runtime || runtime_ok=0
    section_terraform

    if (( runtime_ok )); then
      sec "E — PHASE 1"
      if "$SCRIPT_DIR/verify-phase1.sh"; then good "verify-phase1.sh exited 0"
      else bad "verify-phase1.sh FAILED — read its FAIL lines above"; fi

      sec "F — PHASE 2"
      if "$SCRIPT_DIR/verify-phase2.sh"; then good "verify-phase2.sh exited 0"
      else bad "verify-phase2.sh FAILED — read its FAIL lines above"; fi
    else
      sec "E-F — PHASE 1 and PHASE 2"
      bad "not run: section C could not establish a working Vault. Fix that first."
    fi
  fi

  section_git

  printf '\n'
  hr
  printf '  %d passed   %d failed   %d skipped\n' "$PASSED" "$FAILED" "$SKIPPED"
  hr
  if (( RC == 0 )); then
    if (( STATIC_ONLY )); then
      banner "STATIC CHECKS PASSED — now run without --static"
    else
      banner "EVERYTHING VERIFIED — Phase 1 and Phase 2 are complete"
    fi
  else
    printf '\n  Failures, in the order to fix them:\n'
    printf '    - %s\n' "${FAILURES[@]}"
    printf '\n'
    banner "NOT COMPLETE — $FAILED check(s) failed"
  fi
  return $RC
}

main "$@"
