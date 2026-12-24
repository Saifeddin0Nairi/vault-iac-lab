# Threat Model — where a secret can still reach disk

Standing register for the Trusted Secrets Pipeline. Rows 8–10 are Phase 2/3
problems recorded now, because the mitigation has to be designed in before the
code that creates the exposure gets written.

| # | Vector | Exactly where | Exposure | Control |
|---|---|---|---|---|
| 1 | Unseal shares + initial root token | `~/.vault-lab/init.json` | 3 of 5 shares + the root token = total compromise of every secret this Vault will ever hold | `umask 077`, mode `0600`, outside the repo, blocked by filename in pre-commit. **Prod:** auto-unseal via KMS/HSM; recovery shares split across 5 people who never assemble them |
| 2 | Cleartext session token | `~/.vault-token`, written by `vault login` | Anyone who can read your home directory replays your session until TTL expiry | `bootstrap.sh` never calls `vault login`; it exports `VAULT_TOKEN` and writes `~/.vault-lab/env.sh` (mode `0600`). If you do run `vault login`, `rm -f ~/.vault-token` after |
| 3 | Shell history | `~/.bash_history` | `password=hunter2` on a command line persists in plaintext indefinitely | Every secret value is passed via stdin (`=-`) or `@file`, never as a literal argument |
| 4 | Process arguments | `/proc/<pid>/cmdline` — mode `0444`, readable by **any** local user | A secret in `argv` is readable by every process on the box while yours runs | Same control as #3. `bootstrap.sh` pushes unseal shares onto `curl`'s stdin using a `printf` builtin, so no separate process ever holds one in `argv` |
| 5 | Process environment | `/proc/<pid>/environ` — mode `0400`, owner-only | `VAULT_TOKEN` is readable by your own other processes and by root | Accepted: strictly better than #4, and the token expires in 60 minutes. **Prod:** short-lived tokens from workload identity, never a long-lived export |
| 6 | **Swap** | `disable_mlock = true` lets the kernel page Vault's heap — holding *decrypted* secrets — into the WSL2 swap file at `%LOCALAPPDATA%\Temp\swap.vhdx` | Offline recovery of live secret material from a laptop disk image | Disable swap: add `[wsl2]` then `swap=0` to `%USERPROFILE%\.wslconfig`, then `wsl --shutdown`. **Prod:** mlock enabled, or swap encrypted at the host level |
| 7 | Audit log | `/vault/logs/audit.log` (named volume) | Values are HMAC-SHA256'd with a per-cluster salt, so not plaintext — but the log is a complete map of principal → secret → timestamp. An attacker's shopping list | Named volume, never bind-mounted into the repo; `audit.log` gitignored and hook-blocked. **Prod:** forward to SIEM, alert on `permission denied` |
| 8 | **Terraform state** | `terraform/terraform.tfstate` | Every Vault value read by a **data source** lands in state in cleartext, including `vault_kv_secret_v2.data`. Committing state = committing the secret | **Resolved in Phase 2 by arrangement, not by encryption.** The database credential is fetched with `ephemeral "vault_database_secret"`, which Terraform is structurally unable to persist. The only Vault value still read by a data source is `ssh/deploy-pub` — a public key. `make tf-state` greps for the leak and must print nothing. `*.tfstate*` stays gitignored and hook-blocked |
| 13 | PostgreSQL superuser password | `vault/.env` (mode 0600) and `docker inspect vault-lab-postgres` | Anyone in the `docker` group — effectively root — can read it, and the port is published on loopback | Generated, never a constant, never committed (`.env` gitignored **and** hook-blocked by filename). It is used **once**, by `initdb`; all later admin work goes over the container's local socket and every application login is a Vault-minted dynamic role. **Prod:** `POSTGRES_PASSWORD_FILE` with a Docker/Kubernetes secret, so the value never appears in the container's environment at all |
| 14 | Vault → PostgreSQL hop | `connection_url=...?sslmode=disable` on the compose network | The root password and every minted password cross a network segment in cleartext | `password_authentication="scram-sha-256"` makes Vault send a SCRAM **verifier** rather than the plaintext for root rotation and role creation, so the highest-value credential never crosses the wire at all. The per-role passwords still do. **Prod:** TLS on the connection URL with a pinned CA |
| 15 | Bootstrap DB password | shell variable in `configure-phase2.sh`, briefly in `pg_stat_activity` | A `ps`-watcher or a concurrently connected DBA could catch it during the seconds it is live | Never in `argv` (it reaches both `psql` and `vault write` on stdin) and never on disk. `database/rotate-root` runs immediately afterwards, so it is dead within seconds and **only Vault** knows `vault_root`'s password from then on |
| 16 | Terraform plan file | `terraform plan -out=tfplan` | A plan file is state's twin: unencrypted, and it holds every data-source result | Ephemeral values are excluded from plan files by Terraform itself — that is the guarantee, not a convention. The only data source in the real module returns a public key. `*.tfplan` and `tfplan` are gitignored |
| 17 | Terraform debug logging | `TF_LOG=DEBUG`/`TRACE`, `crash.log` | Logs full HTTP request and response bodies — the AppRole SecretID on the way in, the minted database password on the way out. Ephemerality does not help: this is the wire, not the state | Never set `TF_LOG` while `TF_VAR_vault_secret_id` is exported. If you must, `TF_LOG_PATH` to a file outside the repo and shred it. `crash.log` is gitignored |
| 18 | The deliberate leak | `terraform/insecure-demo/terraform.tfstate` | A real, current `secret/db/creds` password sitting in cleartext in your working tree — put there on purpose, which makes it easy to forget | `make tf-insecure-clean` shreds it. Gitignored and hook-blocked. Rotate afterwards if the lab was ever exposed: `make rotate` |
| 19 | **Orphaned dynamic credentials** | `vault list sys/leases/lookup/database/creds/terraform` | Terraform's ephemeral `Close` does **not** revoke the Vault lease on `hashicorp/vault 5.11.0`, despite upstream documentation. Every plan and every apply leaves a live 1-hour PostgreSQL login nobody is tracking. Measured 2026-08-22: 3 leases before an apply, 5 after | `make tf-clean-leases` after every run. The 1h TTL is the backstop, not the control. **Prod:** alert on lease count for a creds path exceeding concurrent pipeline runs — a climbing count is either this bug or a credential-harvesting loop, and they look identical from the outside |
| 20 | **Revocation that silently fails** | Vault server log, `@message: failed to revoke lease` | Revocation statements that error leave the database login alive while Vault retries with exponential backoff — forever. Root cause here: `REASSIGN OWNED`/`DROP OWNED` need **membership**, a CREATEROLE role only holds **ADMIN OPTION**. Five orphaned logins accumulated in one session before it was noticed | `revocation_statements` reduced to `DROP ROLE IF EXISTS "{{name}}";`. **The real control is detection:** a revocation failure is invisible unless you read the server log. **Prod:** alert on `@message="failed to revoke lease"` — it is a higher-fidelity signal than most IDS rules |
| 9 | **Ansible output** — Phase 3 | `-vvv`, `debug:` tasks, `ansible.log`, CI job logs | A `hashi_vault` lookup printed into a build log is a permanent plaintext leak in a system with different retention rules than Vault | Phase 3 must set `no_log: true` on every task touching a lookup; `ansible.log` gitignored |
| 10 | `terraform.tfvars` | The classic "I'll just put it here for now" file | Precisely the anti-pattern this project exists to eliminate | `*.tfvars` gitignored **and** gitleaks fails the commit |
| 11 | Container inspection | `docker inspect vault`, image layer `ENV` | Compose `environment:` values are visible to anyone in the `docker` group — which is effectively root | Only the throwaway dev-profile root token is an env value; the real config is a read-only bind mount |
| 12 | Transient staging files | `~/.vault-lab/staging_deploy_key` during `configure.sh` | The SSH private key exists on disk for a few seconds between generation and storage | Generated under `umask 077` in a `0700` directory, fingerprint-verified against the stored copy, then `shred`ed. An `EXIT` trap removes it even on abort. `shred` is best-effort on a journalling FS inside a WSL2 VHDX — the real control is the short window and the location |

## Accepted weaknesses

**Static KV credentials for `db/creds`** — *resolved in Phase 2, partially.*
The `database` secrets engine now mints a per-apply PostgreSQL user with a 1h
lease that Vault revokes on its own, and that is what Terraform actually uses.
`secret/db/creds` is deliberately kept alongside it: Phase 4's rotation demo
needs one secret we control end to end, and `terraform/insecure-demo/` needs a
static value to leak into state as the control group. Two credentials, two
jobs — not an oversight.

**Phase 3 will be tempted to put the sudo password in `docker_container.env`.**
It must not. `docker_container` has no write-only argument for `env`, so that
value would land in `terraform.tfstate` *and* in `docker inspect`, readable by
anyone in the `docker` group. The target container is therefore provisioned in
Phase 2 with `PASSWORD_ACCESS=false` and no `USER_PASSWORD`; Ansible sets the
become password at configure time, from Vault, with `no_log: true`.

**A single human holds all five unseal shares.** Shamir's whole point is split
custody; a lab on one laptop cannot deliver it.

**No TLS.** Tokens cross loopback in cleartext. Acceptable only because nothing
but this host can reach port 8200 — which is why the compose port binding is
`127.0.0.1:8200:8200` and not `8200:8200`.
