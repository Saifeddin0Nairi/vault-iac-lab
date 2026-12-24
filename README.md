# Trusted Secrets Pipeline — Vault + IaC

Eliminating plaintext credentials from Terraform and Ansible using HashiCorp Vault.

| Phase | Scope | Status |
|---|---|---|
| **1** | Vault deploy · KV v2 · policies · AppRole | ✅ complete — [`docs/phase1-vault-approle.md`](docs/phase1-vault-approle.md) |
| **2** | Terraform AppRole auth · dynamic DB creds · state hygiene | ✅ built — [`docs/phase2-terraform-vault.md`](docs/phase2-terraform-vault.md) |
| 3 | Ansible runtime lookup (`community.hashi_vault`) | ⬜ not started |
| 4 | Zero-touch secret rotation demo | ⬜ not started |

## Quickstart

```bash
./scripts/00-install-prereqs.sh   # jq, curl, Vault CLI, docker check — idempotent
make hooks        # install the gitleaks / shellcheck pre-commit gates
make bootstrap    # start Vault, init (5 shares / threshold 3), unseal, authenticate
source ~/.vault-lab/env.sh
make configure    # audit device, KV v2, secrets, policies, AppRole
make verify       # 3 checks — the third MUST fail

make configure2   # PostgreSQL, database secrets engine, Phase 2 policy paths
make tf-init      # terraform init for all three root modules
make tf-apply     # 1h dynamic DB credential -> real schema; deploy key -> real host
make verify-all   # THE gate: both phases, one exit code
```

**`make verify-all` is the only status that counts.** Exit 0 means the toolchain
is right, every file is intact, Vault and PostgreSQL are healthy, both phases
pass, both must-fail denials are still denied, and nothing secret is tracked by
git. `make verify-static` runs the file-level half with no Docker and no Vault.

`make help` lists every target.

## Coming back to it (day 2, after a reboot)

The repo lives in **WSL's own filesystem** at `~/vault-iac-lab`, not under `/mnt/d/`.
Vault re-seals on every restart — that is the file backend working as designed.

```bash
cd ~/vault-iac-lab
./scripts/bootstrap.sh --auto-unseal   # starts the container, unseals, re-auths
source ~/.vault-lab/env.sh             # loads VAULT_ADDR + VAULT_TOKEN
./scripts/verify-phase1.sh             # confirm everything still holds
make verify-all                        # or check both phases at once
```

`bootstrap.sh` is idempotent: it skips init, notices what is already running, and
only does the work that is actually missing.

## Layout

```
vault-iac-lab/
├── vault/            docker-compose.yml, config.hcl, postgres-init.sql, *-policy.hcl
├── scripts/          bootstrap.sh, configure*.sh, verify-*.sh, tf-approle-env.sh, lib/
├── terraform/        main module + insecure-demo (leaks on purpose) + deny-demo (must fail)
├── ansible/          Phase 3
└── docs/             phase write-ups, threat model
```

## The one rule

**No secret, key share, token or SecretID ever enters this repository.**
All of it lives in `~/.vault-lab/` (mode `0700`), outside the git tree, and the
`block-vault-artifacts` pre-commit hook fails the commit by filename if you try.

See [`docs/threat-model.md`](docs/threat-model.md) for every place a secret can
still reach disk in this design, and what stops it.

## Requirements

WSL2 Ubuntu · Docker Desktop with WSL integration enabled · Vault CLI · `jq` · `curl` · `openssl` · `ssh-keygen`

**Terraform >= 1.11** from Phase 2 onward. 1.10 introduced ephemeral resources
(what keeps the database password out of state) and 1.11 added write-only
arguments. Check with `terraform version`.

`./scripts/00-install-prereqs.sh` installs the Phase 1 prerequisites and is
safe to re-run. It does **not** install Terraform or Ansible — install those
from the HashiCorp apt repo it already configures.
Do **not** paste the HashiCorp apt lines by hand — `gpg --dearmor` prompts to
overwrite an existing keyring, and because stdin is the pipe from `wget` the
prompt cannot be answered. The script passes `--batch --yes` to avoid it.

> This is a portfolio lab, not a production deployment. TLS is disabled, unsealing
> is manual Shamir on a single host, and the storage backend is `file`. The
> lab-vs-production gaps are enumerated at the end of the Phase 1 write-up.
