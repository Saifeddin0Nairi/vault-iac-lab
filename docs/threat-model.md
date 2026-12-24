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
| 8 | **Terraform state** — Phase 2 | `terraform.tfstate` | Every Vault value Terraform reads lands in state **in cleartext**, including `vault_kv_secret_v2` data attributes. Committing state = committing the secret | `*.tfstate*` gitignored and hook-blocked today. Phase 2 must use an encrypted remote backend and write-only/ephemeral handling |
| 9 | **Ansible output** — Phase 3 | `-vvv`, `debug:` tasks, `ansible.log`, CI job logs | A `hashi_vault` lookup printed into a build log is a permanent plaintext leak in a system with different retention rules than Vault | Phase 3 must set `no_log: true` on every task touching a lookup; `ansible.log` gitignored |
| 10 | `terraform.tfvars` | The classic "I'll just put it here for now" file | Precisely the anti-pattern this project exists to eliminate | `*.tfvars` gitignored **and** gitleaks fails the commit |
| 11 | Container inspection | `docker inspect vault`, image layer `ENV` | Compose `environment:` values are visible to anyone in the `docker` group — which is effectively root | Only the throwaway dev-profile root token is an env value; the real config is a read-only bind mount |
| 12 | Transient staging files | `~/.vault-lab/staging_deploy_key` during `configure.sh` | The SSH private key exists on disk for a few seconds between generation and storage | Generated under `umask 077` in a `0700` directory, fingerprint-verified against the stored copy, then `shred`ed. An `EXIT` trap removes it even on abort. `shred` is best-effort on a journalling FS inside a WSL2 VHDX — the real control is the short window and the location |

## Accepted weaknesses

**Static KV credentials for `db/creds`** are inferior to Vault's `database`
secrets engine, which mints a per-run database user with a ~1h TTL and revokes
it automatically — a leaked credential would expire on its own with no rotation
script at all. KV v2 is used here because Phase 4's rotation demo needs a secret
we control end to end, and there is no live database attached yet. Recorded, not
defended.

**A single human holds all five unseal shares.** Shamir's whole point is split
custody; a lab on one laptop cannot deliver it.

**No TLS.** Tokens cross loopback in cleartext. Acceptable only because nothing
but this host can reach port 8200 — which is why the compose port binding is
`127.0.0.1:8200:8200` and not `8200:8200`.
