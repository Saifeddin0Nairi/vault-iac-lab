# Threat Model — where a secret can still reach disk

Standing register for the Trusted Secrets Pipeline. Rows 8–10 were Phase 2/3
problems recorded before the code that creates the exposure was written.
Rows 21–28 were added by Phase 3 and are the Ansible-specific vectors; the
numbers marked **measured** were observed with `ansible-playbook -vvv` on
ansible-core 2.19.12, not assumed.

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
| 9 | **Ansible output** — Phase 3 | `-vvv`, `debug:` tasks, `ansible.log`, CI job logs | A `hashi_vault` lookup printed into a build log is a permanent plaintext leak in a system with different retention rules than Vault | **Resolved in Phase 3.** `no_log: true` on every task that touches a Vault value; `ansible/playbooks/leak-demo.yml` is the control group that shows the same fetch without it. Broken out into rows 22–23 |
| 10 | `terraform.tfvars` | The classic "I'll just put it here for now" file | Precisely the anti-pattern this project exists to eliminate | `*.tfvars` gitignored **and** gitleaks fails the commit |
| 11 | Container inspection | `docker inspect vault`, image layer `ENV` | Compose `environment:` values are visible to anyone in the `docker` group — which is effectively root | Only the throwaway dev-profile root token is an env value; the real config is a read-only bind mount |
| 12 | Transient staging files | `~/.vault-lab/staging_deploy_key` during `configure.sh` | The SSH private key exists on disk for a few seconds between generation and storage | Generated under `umask 077` in a `0700` directory, fingerprint-verified against the stored copy, then `shred`ed. An `EXIT` trap removes it even on abort. `shred` is best-effort on a journalling FS inside a WSL2 VHDX — the real control is the short window and the location |
| 21 | **Ansible module payload** — Phase 3 | controller `~/.ansible/tmp/ansible-local-*/tmp*`, target `~/.ansible/tmp/ansible-tmp-*/AnsiballZ_<module>.py` | The AnsiballZ payload carries every MODULE ARGUMENT. A fetched password handed to a module is therefore written to a real file on **both** machines and removed afterwards with plain `rm -f -r`, not `shred`. **Measured** at `-vvv`: `PUT .../tmp* TO .../AnsiballZ_command.py` | `pipelining = true` in `ansible/ansible.cfg`. With it, `-vvv` shows only `EXEC /bin/sh -c '/usr/bin/python3 && sleep 0'` — the payload is piped to the interpreter's stdin and no file exists. Requires `requiretty` to be unset in the target's sudoers (Alpine does not set it). `verify-phase3.sh` CHECK 6 counts leftover `AnsiballZ_*` files |
| 22 | **A task without `no_log`** | `-vvv` stdout, the play recap, any CI job log | Arguments are already protected: `community.hashi_vault` marks `secret_id`, `token` and `password` `no_log=True` in its own argspec, so even on 2.19 `-vvv` showed `"secret_id": "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"`. On **ansible-core 2.20+ the `invocation` block is absent from the task result entirely** (`INJECT_INVOCATION`, default `False`), so arguments cannot leak this way at all. **Results still can, and do.** `vault_login` prints `login.auth.client_token` in full; `vault_kv2_get` prints the secret **three times** — `data.data`, `raw.data.data` and `secret`; a `debug:` task prints it a fourth. **Measured on 2.19.12 and 2.21.2** | `no_log: true` on every task that RETURNS a Vault value, including `set_fact`. Argspec `no_log` covers what goes in; task `no_log` covers what comes out; only the first is automatic. `ansible/playbooks/leak-demo.yml` runs both halves in one play so the contrast is one screenshot. **Prod:** a CI log is not a secret store — treat any run that omitted `no_log` as a disclosure and rotate |
| 23 | **`ANSIBLE_LOG_PATH`** | wherever it points; `log_path` in `ansible.cfg` | Every task result is **appended** in cleartext, forever, with no rotation and no size limit — including everything returned before you remembered `no_log`. The environment variable **overrides** `ansible.cfg`, so a clean config file proves nothing | `log_path` is deliberately absent from `ansible/ansible.cfg`; `verify-phase3.sh` CHECK 6 **fails** if the file sets it or if `ANSIBLE_LOG_PATH` is exported. `ansible.log` is gitignored. `make ansible-leak` sets it on purpose, then `make ansible-leak-clean` shreds it |
| 24 | **Fact cache** | `~/.ansible/fact_cache/<host>` with `fact_caching = jsonfile` | `no_log` suppresses **display**, not **storage**. A `set_fact` carrying `cacheable: true` is written to the cache plugin's backing store, where it outlives the play, survives a reboot, and is readable by anything that can read your home directory | `fact_caching = memory` in `ansible/ansible.cfg`, and **no `set_fact` in this repo sets `cacheable`**. Both are asserted by `verify-all.sh` section B and `verify-phase3.sh` CHECK 6. **Prod:** if you need a cache, it must be encrypted at rest and excluded from backups |
| 25 | `.retry` files | repo root, `<playbook>.retry` | Not a secret — a list of hosts that failed. It is still untracked litter that a `git add -A` commits, and it tells a reader exactly which of your machines are broken | `retry_files_enabled = false` (already the ansible-core default since 2.8, set explicitly so a future edit has to argue with a comment). `*.retry` gitignored. Counted by CHECK 6 |
| 26 | **ControlMaster sockets** | `~/.ansible/cp/<hash>` — dir `0700`, socket `0600` | Not a credential, something worse: an **already-authenticated** channel to the target, usable with no key and no password for `ControlPersist` seconds after the play ends. Default is 60s | `ControlPersist=10s` in `ansible/ansible.cfg`. Long enough to keep a play fast, short enough that the window is shut before you finish reading the recap. `make ansible-facts` counts live sockets. **Prod:** the socket directory belongs on a per-user tmpfs, not in `$HOME` |
| 27 | **The fact, after the play** | the `ansible-playbook` process heap | A non-cacheable `set_fact` is never written anywhere and dies with the process — but while the process lives, the value is in RAM, which the kernel may page to the **WSL2 swap file** (row 6), and any later task that templates it **without** `no_log` re-exposes it | Nothing is cacheable; PLAY 3 revokes the Vault token so the *token* is dead even if the memory is recovered; the become password's blast radius is one container. The real control for the memory itself is row 6's `swap=0`. **Prod:** short-TTL dynamic credentials, so a recovered value is already expired |
| 28 | **The private key in `ssh-agent`** | the agent process's heap; `/proc/<agent-pid>/mem` | The honest answer to "Ansible needs the private key". It is never written to a file — it goes Vault → module return value → `ssh-add` stdin → agent memory. But the agent's memory is readable by **the same UID and by root**, and it is pageable | `ssh-add -t 900` expires it; PLAY 3 runs `ssh-add -D`; `make ansible-agent-stop` kills the agent; the agent is a **throwaway** started by `ansible-approle-env.sh`, never your personal one. `verify-phase3.sh` CHECK 5 greps the repo, `~/.ansible` and `~/.vault-lab` for `BEGIN OPENSSH ... PRIVATE KEY` and fails if it finds one. **Prod:** an SSH CA issuing 5-minute certificates, so there is no long-lived private key to hold |
| 29 | **The hash in `/etc/shadow`** | `docker exec vault-lab-ssh-target cat /etc/shadow` | The sudo password's sha512-crypt hash necessarily lands on the target — that is what a password *is*. Anyone in the `docker` group (effectively root) can read it and run it through a cracker offline | 32 random alphanumeric characters, so offline cracking is not a threat model, it is arithmetic. Crucially it is **NOT** in `docker inspect` — that is the entire reason `USER_PASSWORD` was kept out of `docker_container.env` in Phase 2. `verify-phase3.sh` CHECK 3 compares this hash to Vault's byte for byte |

| 30 | **A module's own working file** | `remote_tmp` on the target (`/root/.ansible/tmp` when `become: true`) | Row 21's `pipelining = true` removes the module PAYLOAD, not every file a module creates. `ansible.builtin.replace` with `validate` must write a candidate file before `visudo` can check it; `ansible.builtin.copy` stages through `atomic_move`. Observed on the first real run: *Module remote_tmp /root/.ansible/tmp did not exist and was created with a mode of 0700* | **Arranged away, not prevented.** The only two tasks that stage a file carry non-confidential content — a copy of `/etc/sudoers` and the deliberately non-secret `/etc/vault-lab-phase3.stamp`. Everything confidential travels on **stdin**: the become password to `sudo -S`, the hash to `chpasswd --encrypted`, the private key to `ssh-add`. **Prod:** `remote_tmp` on a tmpfs, and treat any module that needs a temp file for a secret value as a design error |

## Accepted weaknesses

**Static KV credentials for `db/creds`** — *resolved in Phase 2, partially.*
The `database` secrets engine now mints a per-apply PostgreSQL user with a 1h
lease that Vault revokes on its own, and that is what Terraform actually uses.
`secret/db/creds` is deliberately kept alongside it: Phase 4's rotation demo
needs one secret we control end to end, and `terraform/insecure-demo/` needs a
static value to leak into state as the control group. Two credentials, two
jobs — not an oversight.

**Phase 3 was tempted to put the sudo password in `docker_container.env`.**
It did not. `docker_container` has no write-only argument for `env`, so that
value would land in `terraform.tfstate` *and* in `docker inspect`, readable by
anyone in the `docker` group. The target container is provisioned in Phase 2
with `PASSWORD_ACCESS=false` and no `USER_PASSWORD`; `ansible/playbook.yml`
PLAY 2 sets the become password from Vault, with `no_log: true`, using
`ansible.builtin.user`, which on Alpine feeds `chpasswd --encrypted` on stdin.

**The target re-opens its own hole on every restart.** The image's init script
appends `deploy ALL=(ALL) NOPASSWD: ALL` to `/etc/sudoers` each time the
container starts, and the last matching sudoers rule wins. Phase 3 rewrites
that line, but a `docker restart` — or a WSL reboot, since the container is
`restart = "unless-stopped"` — puts it back. **Re-run `make ansible-run` after
any restart**, and treat this as what it is: configuration drift that a real
fleet would catch with a scheduled compliance run, not a one-shot fix.
`verify-phase3.sh` CHECK 4 is that compliance run.

**Ansible installs `python3` into the target at runtime.** The image is Alpine
and ships no interpreter, so PLAY 2 runs `apk add --no-cache python3` through
`ansible.builtin.raw`. That needs outbound network from the container, and it
is undone by any `docker rm`. Acceptable in a lab; in production the
interpreter is part of the image, and a host that needs `raw` to bootstrap
itself is a host your golden image failed to cover.

**The secret scan on GitHub runs after the push.** The commit hook stops a
secret before it enters Git, but only on a machine where `make hooks` has been
run, and `git commit --no-verify` walks past it. GitHub Actions repeats the
scan on every push, where nobody can skip it. That scan **detects** a leak and
cannot prevent one: by then the value is on GitHub, so the answer is to rotate
it, not to delete the commit.

The August 2026 repository showed why the order matters. Its first commit was
made before `make hooks` had ever been run, and it carried two invented
credentials from the Phase 1 write-up. **A gate installed on day two cannot
protect day one.** Here the first commit is the gate itself, both values were
redacted before the write-up was committed, and `.gitleaks.toml` still refuses
to allowlist `docs/`.

**A single human holds all five unseal shares.** Shamir's whole point is split
custody; a lab on one laptop cannot deliver it.

**No TLS.** Tokens cross loopback in cleartext. Acceptable only because nothing
but this host can reach port 8200 — which is why the compose port binding is
`127.0.0.1:8200:8200` and not `8200:8200`.
