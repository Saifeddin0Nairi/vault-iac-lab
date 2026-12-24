# Phase 3: Dynamic Secret Injection in Ansible

> **Goal:** an Ansible run that holds no credential of its own. It authenticates
> to Vault as a machine, fetches a sudo password and an SSH private key that
> exist nowhere on this disk, uses both against a real host, and revokes its own
> session before it exits.

| | |
|---|---|
| **Depends on** | Phase 1 (`docs/phase1-vault-approle.md`) — KV v2, AppRole, audit device · Phase 2 (`docs/phase2-terraform-vault.md`) — the `vault-lab-ssh-target` container and the `ssh/deploy-pub` split |
| **Adds** | `secret/ansible/become`, the whole `ansible/` tree, `configure-phase3.sh`, `ansible-approle-env.sh`, `verify-phase3.sh` |
| **Changes** | `vault/ansible-policy.hcl`, `scripts/lib/common.sh`, `scripts/verify-all.sh`, `Makefile`, `README.md`, `docs/threat-model.md`, `.pre-commit-config.yaml` — seven files, each diffed in §1.2 |
| **Must-fail proof** | `make ansible-deny` — the **terraform** AppRole is refused the become password, HTTP 403 |
| **Verified on hardware** | `make verify-all`: 58 passed, 0 failed, 0 skipped, sections A–H. Tag `phase3-verified` |
| **Done means** | `make verify-all` exits 0 across all three phases on your machine. Nothing else counts. |
| **Written before the first run** | Everything that needs Docker, Vault, Terraform or the target host. Those blocks are labelled **EXPECTED OUTPUT**. |
| **Measured before the first run** | `community.hashi_vault 7.1.0` against a stub HTTP server returning Vault-shaped 200/400/403 responses, on **two** ansible-core versions: `2.19.12` and **`2.21.2` — the one this lab uses**. Every `-vvv` block below is **real captured output**, reproduced verbatim; the only fiction is the host it talked to. Where the two versions print differently, both are shown (§2 "Version note"). Plus: `shellcheck -x` clean on all 12 scripts, `bash -n`, `ansible-playbook --syntax-check` on all 4 playbooks, `ansible-config dump` to confirm every `ansible.cfg` setting takes effect, HCL parse + duplicate-`path` check on both policy files, the pre-commit block filter tested against 7 must-block / 7 must-pass paths, and `make -n`. |

---

## 0. Read this first: the four problems, and what each one actually cost

### A. `secret/ansible/become` did not exist, and Ansible must not create it

It is created by **`scripts/configure-phase3.sh`, with the operator token**, and
`ansible-policy` grants `read` on it and nothing else.

That asymmetry is the point. `create`/`update` on `secret/data/ansible/become`
would let a compromised playbook run **rewrite its own sudo password** — which is
the ability to lock you out of your own fleet, or to install a password it
already knows on a host it does not yet control. Read is enough to *use* a
credential. Write is enough to *own* the host.

**`ansible-policy` now has 9 paths, not 7.** Phase 1 is not frozen and this repo
does not pretend it is. Both policy files carry `PHASE 1 — unchanged` /
`PHASE 2 — added` / `PHASE 3 - added` headers, exactly as Phase 2 established.
Nothing was removed; nothing that any must-fail check denies has been granted.

### B. Setting a password does not make sudo ask for one

The target was built by Phase 2 with `SUDO_ACCESS=true` and no `USER_PASSWORD`.
The image's init script does this, verbatim:

```bash
if [[ -n "$USER_PASSWORD" || (-n "$USER_PASSWORD_FILE" && -f "$USER_PASSWORD_FILE") ]]; then
    echo "${USER_NAME} ALL=(ALL) ALL" >> /etc/sudoers
else
    echo "${USER_NAME} ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
fi
```

So `/etc/sudoers` ends with `deploy ALL=(ALL) NOPASSWD: ALL`.

**Correcting the brief:** having Ansible set the user's password is only half the
job. With that sudoers line in place sudo never prompts, so `ansible_become_password`
is decoration — a *wrong* password would work exactly as well as the right one, and
your demo would prove nothing. PLAY 2 therefore does two things:

1. `ansible.builtin.user` sets the password from the hash Vault holds
2. `ansible.builtin.replace` rewrites the sudoers line to `deploy ALL=(ALL) ALL`,
   with `validate: 'visudo -cf %s'`

and then task 6 asserts that `sudo -k -n /bin/true` **fails**. That assertion is
the deliverable; the password is just the mechanism.

Three details that are easy to get wrong:

- **`replace`, not `lineinfile`.** The init script *appends* on every container
  start, so after three restarts there are three `NOPASSWD` lines. Only the last
  matching sudoers rule wins. `lineinfile` would edit one of them and leave the
  rest; `replace` rewrites all of them.
- **A file in `/etc/sudoers.d/` cannot fix this.** `#includedir /etc/sudoers.d`
  sits *above* the appended line in `/etc/sudoers`, and later rules override
  earlier ones — so the appended `NOPASSWD` beats anything you drop in the
  directory. The main file has to be edited.
- **It comes back.** A `docker restart` re-appends the line, and Terraform sets
  `restart = "unless-stopped"`, so a WSL reboot does it too. Re-run
  `make ansible-run` afterwards. This is configuration drift, and
  `verify-phase3.sh` CHECK 4 is the compliance run that catches it. See
  threat-model "Accepted weaknesses".

And the injection route Phase 2 forbade stays forbidden: `docker_container` has
no write-only argument for `env`, so a `USER_PASSWORD` there would land in
`terraform.tfstate` **and** in `docker inspect`. It is not there.

### C. `secret_id_num_uses=1` — one play, one login. Measured.

**Answer: the module form authenticates once per task. The lookup form
authenticates once per *evaluation*, and Jinja re-evaluates.**

Measured with a counting lookup plugin, ansible-core 2.19.12:

| How the secret is written | Vault logins per run |
|---|---|
| lookup in a play-level `vars:` entry, dereferenced by 3 tasks | **3** |
| the same lookup materialised once with `set_fact` | **1** |
| lookup in a play-level `vars:` entry, 2 hosts in the play | **2** (one per host) |
| `vault_login` module, `hosts: controller` (1 host) | **1** |

Phase 2 already proved the unit is one *walk*, not one command. Phase 3's unit is
one *evaluation*, not one task — which is worse, because it is invisible in the
playbook source.

**The fix, and it is not `secret_id_num_uses=0`:** log in exactly once with
`community.hashi_vault.vault_login`, store the token with `set_fact`, and give
every later Vault call `auth_method: token`. `ansible/playbook.yml` performs
exactly **one** `auth/approle/login`, in PLAY 1 task 2. Everything after it
spends a token that is already in hand.

`secret_id_num_uses=0` would mean an unlimited-use SecretID: a value that, if it
leaks from a CI log or a `/proc` read, authenticates as Ansible for its whole TTL
and every run after. Single-use means a stolen SecretID is either already spent —
or, if the attacker gets there first, **your run fails**, which is a detection.
Turning it off converts a detection into silence.

### D. Ansible needs the private key. Here is exactly where it lives.

**It is never written to a file, and the honest word for where it *is* is "RAM".**

```
Vault ──HTTP body──▶ hvac ──▶ vault_kv2_get return value ──▶ ansible-playbook heap
                                                          │
                                              ssh-add stdin (a pipe)
                                                          ▼
                                                  ssh-agent heap
```

| Question | Answer |
|---|---|
| Does it touch a file? | **No.** `ansible.cfg` sets `pipelining = true`, so the module payload carrying it is piped to the interpreter instead of written to `~/.ansible/tmp` — proven at `-vvv` in §8. |
| Where does it end up? | The `ssh-agent` process's heap. Nowhere else. |
| For how long? | `ssh-add -t 900` — 15 minutes. Shorter than the 60-minute Vault token on purpose: the key is the higher-value credential. |
| What removes it? | The `-t` lifetime; PLAY 3's `ssh-add -D`; `make ansible-agent-stop`; the agent dying. Three of those four are automatic. |
| Whose agent? | A **throwaway** one that `ansible-approle-env.sh` starts. Never your personal agent — which is why `ssh-add -D` is guarded on `VAULT_LAB_AGENT_PID`. |
| What is the residual exposure? | The agent's memory is readable by the same UID and by root, and it is pageable — so it can reach the WSL2 swap file. That is threat-model row 6 again, and its control is still `swap=0` in `.wslconfig`. |
| Is "secrets never touch disk" therefore true? | **Yes for the key material, and only because the agent exists.** Drop the agent and use `ansible_ssh_private_key_file` and the claim collapses immediately. |

`verify-phase3.sh` CHECK 5 measures it instead of trusting it: it greps the repo,
`~/.ansible` and `~/.vault-lab` for `BEGIN OPENSSH ... PRIVATE KEY` and fails if it
finds anything.

---

## 1. What Phase 3 actually builds

```
  ── credentials in ──────────────────────────────────────────────────────────
  VAULT_LAB_ROLE_ID      RoleID    from ~/.vault-lab/approle/ansible.role_id
  VAULT_LAB_SECRET_ID    SecretID  response-wrapped, single-use, 10m TTL
  SSH_AUTH_SOCK          a throwaway, EMPTY ssh-agent

  ── PLAY 1 · controller only ────────────────────────────────────────────────
  ansible  ──(1) auth/approle/login ──────────▶  Vault :8200      [THE ONE LOGIN]
           ◀─── 60m token, ansible-policy ─────

           ──(2) read secret/data/ansible/become ▶ Vault
           ◀─── password + password_hash ──────   no_log, into a fact

           ──(3) read secret/data/ssh/deploy ────▶ Vault
           ◀─── private_key ───────────────────   no_log, straight into ssh-add's stdin

           ──(4) read secret/data/ssh/deploy-pub ▶ Vault
           ◀─── public_key ────────────────────   printed on purpose; not a secret

           ──(5) ssh-add -L  ==  deploy-pub       the pair still matches

  ── PLAY 2 · the target, over SSH from the agent ────────────────────────────
           ──(6) raw: apk add python3 ─────────▶  vault-lab-ssh-target :2222
           ──(7) user: password={{ hash }} ────▶  chpasswd --encrypted on stdin
           ──(8) replace NOPASSWD -> ALL ──────▶  /etc/sudoers, visudo-validated
           ──(9) sudo -k -n MUST FAIL ─────────▶  proof that sudo now asks
           ──(10) copy as root ────────────────▶  /etc/vault-lab-phase3.stamp

  ── PLAY 3 · destroy what this run created ──────────────────────────────────
           ──(11) auth/token/revoke-self ──────▶  Vault
           ──(12) ssh-add -D                      the agent is empty again

  ── what is left on disk ────────────────────────────────────────────────────
           nothing.  ./scripts/verify-phase3.sh CHECK 5 and CHECK 6 prove it.
```

### 1.1 New files

| File | Why it exists |
|---|---|
| `ansible/ansible.cfg` | the four settings that keep secrets out of temp files, logs, caches and retry files. Read the comments — `pipelining = true` is the load-bearing line |
| `ansible/inventory/inventory.ini` | one target, one controller, and **no credential of any kind** |
| `ansible/requirements.yml` | `community.hashi_vault >=7.1.0,<8.0.0`. `hvac` is deliberately *not* in it — see §2 |
| `ansible/playbook.yml` | the real thing: three plays, one AppRole login |
| `ansible/playbooks/lookup-variant.yml` | the same fetch written with lookup plugins, including the trap that burns the SecretID |
| `ansible/playbooks/deny-demo.yml` | the must-fail. Sibling of `terraform/deny-demo/` |
| `ansible/playbooks/leak-demo.yml` | the control group. Sibling of `terraform/insecure-demo/`. Prints a live secret on purpose |
| `scripts/configure-phase3.sh` | writes `secret/ansible/become` with the operator token; re-applies both policies |
| `scripts/ansible-approle-env.sh` | mints one response-wrapped SecretID per run and starts the throwaway agent. Sibling of `tf-approle-env.sh` |
| `scripts/verify-phase3.sh` | six checks, the second must fail |
| `docs/phase3-ansible-vault.md` | this file |

### 1.2 Phase 1 / Phase 2 files changed, and exactly what changed

| File | Change | Why |
|---|---|---|
| `vault/ansible-policy.hcl` | **+2 paths** under a `PHASE 3 - added` header (`secret/{data,metadata}/ansible/become`, `read` only). Header rewritten to say Phase 3 extends it. "DELIBERATELY ABSENT" gains two entries: `create`/`update` on the become path, and `sys/wrapping/wrap`. 7 paths → 9 | §0.A |
| `scripts/lib/common.sh` | **appended** a `PHASE 3 — Ansible` section: `ANSIBLE_APPROLE`, `VAULT_BECOME_*`, `SSH_TARGET_*`, `LAB_KNOWN_HOSTS`, `PHASE3_STAMP`, and `ssh_target_running()` / `target_exec()` / `become_secret_exists()`. Nothing above it was touched | same reason Phase 2 put its names here: four files must agree on these strings. `ssh_target_running()` is written to match your `lab_container_running()` |
| `scripts/verify-all.sh` | §A: ansible-core >= 2.17 gate, hvac-importable-by-*ansible's* interpreter check, collection presence. §B: 10 new `EXPECTED_FILES`, Phase 3 policy assertions, `--syntax-check` on all 4 playbooks, an `ansible.cfg` tamper check, and the manifest block now prefers `phase3-manifest.sha256`. New **section H** delegating to `verify-phase3.sh`, run after G so the letters stay in order. Header/usage/mode strings updated `A-G` → `A-H` | the gate has to cover all three phases or it is not the gate |
| `Makefile` | +11 targets (`configure3 verify3 ansible-deps ansible-run ansible-check ansible-lookup ansible-deny ansible-leak ansible-leak-clean ansible-agent-stop ansible-facts`), `.PHONY` extended, `verify-all` help text now says three phases. No existing recipe changed | — |
| `README.md` | phase table row 3 → built; quickstart gains `configure3` / `ansible-deps` / `ansible-run`; layout line for `ansible/`; a new Requirements paragraph on `ansible-core >= 2.17` and `pipx inject` | the apt trap in §2 costs an hour if it is not written down |
| `docs/threat-model.md` | rows **21–29** added (Ansible vectors); row **9** rewritten from "Phase 3 must…" to what Phase 3 did; the Phase 3 paragraph in "Accepted weaknesses" rewritten and two new weaknesses added | §8 |
| `.pre-commit-config.yaml` | `block-vault-artifacts` `files:` regex gains `(^|/)ansible.*\.log$` and `\.retry$` | `.gitignore` already covered both — this is the brace that *fails the commit* instead of ignoring silently. Filter re-tested against 7 must-block / 7 must-pass paths |

**Nothing else was touched.** `terraform/`, `vault/tf-policy.hcl`, `vault/config.hcl`,
`docker-compose.yml`, `bootstrap.sh`, `configure.sh`, `configure-phase2.sh`,
`verify-phase1.sh`, `verify-phase2.sh`, `tf-approle-env.sh`, `teardown.sh`,
`.gitignore`, and both earlier phase docs are byte-identical to the Phase 2 version.

> **One known wart, left alone because it is a Phase 2 file.**
> `scripts/tf-approle-env.sh` ends with `tf_approle_env` followed by
> `unset TF_APPROLE_SCRIPT_DIR`. A sourced file returns the status of its *last*
> command, so `source ./scripts/tf-approle-env.sh && terraform …` runs terraform
> even when minting the SecretID failed. `ansible-approle-env.sh` handles this
> with an explicit `if … then true else false fi`. The same line would fix the
> Terraform helper.

---

## 2. Install: ansible-core, the collection, and `hvac`

**`scripts/00-install-prereqs.sh` does NOT install Ansible.** It installs `jq`,
`curl` and the Vault CLI, disables the systemd `vault` server, and configures the
HashiCorp apt repo for Terraform. Ansible is not in it, and Ansible does not come
from that repo.

**Do not use `apt install ansible-core` on Ubuntu 24.04.** It gives you 2.16.
`community.hashi_vault` 7.x declares `requires_ansible: '>=2.17.0'` in its
`meta/runtime.yml`, so the *collection install* fails — before you have written a
single task — with a message about Ansible versions that sends most people
looking at their playbook.

**Look before you install.** pipx names a venv after the package, and
`ansible` and `ansible-core` are two different packages. If you already have
one and install the other, pipx creates a second venv and then **refuses to
repoint the shims in `~/.local/bin`**, because they already belong to the first
one. You end up with a venv whose binaries are on `PATH` and a venv where you
injected `hvac` — and they are not the same venv.

```bash
pipx list | grep -E 'package (ansible|ansible-core)'
```

**Case 1 — nothing listed.** Fresh install:

```bash
sudo apt-get update && sudo apt-get install -y pipx
pipx install ansible-core
pipx inject ansible-core hvac      # SAME venv name as the install above
pipx ensurepath                    # then open a NEW shell
```

**Case 2 — `package ansible ...` is already listed.** You have the full
`ansible` package. Keep it; it satisfies everything Phase 3 needs (core well
past 2.17, and it *bundles* `community.hashi_vault`). Inject into **that** venv
and do not install `ansible-core` alongside it:

```bash
pipx inject ansible hvac
```

**Case 3 — both are listed.** That is the collision. Whichever venv owns
`~/.local/bin/ansible` is the one that runs; the other is dead weight that will
confuse you again in a month. Find out which, then remove the loser:

```bash
readlink -f ~/.local/bin/ansible          # -> .../pipx/venvs/<winner>/bin/ansible
pipx uninstall ansible-core               # if the winner is "ansible"
#   or
pipx uninstall ansible && pipx install ansible-core && pipx inject ansible-core hvac
```

Then, in every case, the collection into the repo (`ansible/collections/`,
gitignored):

```bash
cd ~/vault-iac-lab
make ansible-deps
```

`hvac` is a Python library, not a Galaxy collection, so `ansible-galaxy` will
never install it. It must be importable by **the interpreter that runs
ansible-core**, which with pipx is never the `python3` first on your `$PATH`.
`pip install hvac` into your system python looks like it worked and changes
nothing — and so does `pipx inject` into the wrong venv, which is why the check
below asks *ansible* which interpreter it uses instead of assuming.

Prove all three, rather than assuming:

```bash
ansible --version                       # core >= 2.17
ansible --version | grep 'python version'
"$(ansible --version | grep 'python version' | sed -E 's/.*\((\/[^)]*)\)[[:space:]]*$/\1/')" \
  -c 'import importlib.metadata as m; print("hvac", m.version("hvac"))'
cd ansible && ansible-galaxy collection list community.hashi_vault
```

**EXPECTED OUTPUT**

```
ansible [core 2.21.2]
  python version = 3.12.3 (main, ...) [GCC 13.3.0] (/home/saif/.local/share/pipx/venvs/ansible/bin/python)
hvac 2.4.0

# /home/saif/vault-iac-lab/ansible/collections/ansible_collections
Collection             Version
---------------------- -------
community.hashi_vault  7.1.0
```

The venv name in the second line must match the venv you injected `hvac` into.
If it does not, you are in Case 3 above.

`verify-all.sh` section A now runs exactly these three checks for you. If `hvac`
is missing, the first Vault task dies with the standard Ansible message, which is
at least honest about the cause:

```
Failed to import the required Python library (hvac) on <host>'s Python
/usr/bin/python3. Please read the module documentation and install it in the
appropriate location. If the required library is installed, but Ansible is using
the wrong Python interpreter, please consult the documentation on
ansible_python_interpreter
```

**Version note — read this before you compare your output to mine.**

Everything here was checked against `community.hashi_vault` **7.1.0** on two
ansible-core versions: **2.19.12** and **2.21.2** (yours). The *behaviour* is
identical on both — same denial, same login count, same pipelining effect. What
changed is what ansible **prints**:

| | 2.19.12 | 2.21.2 |
|---|---|---|
| Task failure | `[ERROR]: Task failed: Module failed: …` | same |
| Pipelining trace | `Pipelining is enabled.` then `EXEC /bin/sh -c '<python> && sleep 0'` | no such line; `EXEC /bin/sh -c <python>`. **The absence of any `PUT` is the tell** |
| `invocation.module_args` in a task result | printed at `-vvv` | **not present at all.** 2.20 added `INJECT_INVOCATION` (ini `inject_invocation`, env `ANSIBLE_INJECT_INVOCATION`), default **`False`** |
| `ansible-config dump --only-changed` | lists a setting if its *source* is your file | filters on *value*, so a setting equal to the default is hidden. Use `ansible-config dump \| grep ansible.cfg` |

On 2.17/2.18 the failure form is `fatal: [host]: FAILED! => {"msg": "…"}`; the
message text is identical.

The `invocation` change is a real security improvement and worth a sentence in
the report: on 2.20+ module **arguments** are not in the task result at all
unless you opt in, so a `-vvv` transcript can no longer leak them by accident.
It also means the `VALUE_SPECIFIED_IN_NO_LOG_PARAMETER` demo in §9.1 needs
`ANSIBLE_INJECT_INVOCATION=1` on your version.

---

## 3. The policy, extended again

```hcl
# PHASE 3 - added

path "secret/data/ansible/become" {
  capabilities = ["read"]
}

path "secret/metadata/ansible/become" {
  capabilities = ["read"]
}
```

| | `ansible-policy` | `tf-policy` |
|---|---|---|
| `secret/data/ssh/deploy` (private key) | **read** | denied — Phase 1 CHECK 3, Phase 2 CHECK 4 |
| `secret/data/ssh/deploy-pub` (public key) | read | read |
| `secret/data/ansible/become` | **read** | **denied — Phase 3 CHECK 2** |
| `database/creds/terraform` | denied | read |
| `create`/`update` on any secret | **none** | none |
| `auth/token/{lookup,renew,revoke}-self` | yes | yes |

Two things this table is claiming, both testable:

**Neither identity can write anything.** Terraform and Ansible are both pure
consumers. Every write in this lab — enabling engines, minting the deploy key,
creating the become password, applying policy — happens in a `configure*.sh`
script with the operator token. A machine identity that can write to Vault can
rewrite the credentials that gate everything downstream of it.

**The denials are symmetric.** Phase 2 proved Terraform cannot read Ansible's
private key. Phase 3 proves Terraform cannot read Ansible's sudo password either.
Same AppRole, same login mechanism, different scope — which is the whole argument
for two roles instead of one.

`auth/token/lookup-self` earns its keep in this phase: `token_validate: true` on
the first `vault_kv2_get` makes the module verify the token before using it, so
an expired 60-minute token fails at task 3 with *invalid token* rather than at
task 7 with a confusing `Forbidden`.

---

## 4. The become password, end to end

### 4.1 Where the hash is computed, and why not in the play

`ansible.builtin.user` needs a **pre-hashed** password. There are two places to
compute it and only one of them works.

| | `password_hash()` in the play | `openssl passwd -6` in `configure-phase3.sh` |
|---|---|---|
| Salt | random per run | fixed, generated once, stored in Vault next to the password |
| Idempotent? | **No** — a new salt every run means a new hash every run, so the task reports `changed` forever | **Yes** — same input, same output, `changed` only when the secret is rotated |
| Controller deps | needs `passlib` on Python 3.13+, because the stdlib `crypt` module was removed | none |
| Where the cleartext lives | in the playbook's memory *and* in the hashing filter | in one shell variable in one script, for milliseconds |

So `configure-phase3.sh` generates a 32-character alphanumeric password, a
16-character salt, and the hash, and stores all three:

```bash
pw="$(openssl rand -base64 48   | tr -dc 'A-Za-z0-9' | cut -c1-32)"
salt="$(openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-16)"
hash="$(printf '%s' "$pw" | openssl passwd -6 -salt "$salt" -stdin)"
```

`-stdin` and not a positional argument, because `openssl passwd -6 <password>`
puts the cleartext into `argv`, and `/proc/<pid>/cmdline` is mode `0444` —
readable by every local user on the box. Threat-model row 4.

The JSON payload is built with `printf`, which is a **bash builtin**, so it never
becomes a process argument either, and goes to Vault on stdin:

```bash
printf '{"data":{"username":"%s","password":"%s","password_hash":"%s","salt":"%s"}}' \
  "$SSH_TARGET_USER" "$pw" "$hash" "$salt" \
  | vault write secret/data/ansible/become -
```

`vault write <path> -` reading a full JSON payload from stdin is the same form
`configure-phase2.sh` already uses for `database/roles/terraform`, and writing to
`secret/data/<p>` is exactly what `vault kv put secret/<p>` does underneath. The
script then reads the hash back and re-derives it from the stored password before
declaring success — a truncated write otherwise succeeds and fails hours later as
"sudo: incorrect password".

**The salt is not a secret.** It sits in `/etc/shadow` in the clear on every Linux
machine in the world. It is in Vault so the hash is reproducible, and it rotates
with the password.

### 4.2 What the play does with it

```yaml
- name: Set the deploy user's password from the hash Vault holds
  ansible.builtin.user:
    name: "{{ hostvars['localhost'].phase3_target_user }}"
    password: "{{ hostvars['localhost'].phase3_password_hash }}"
    update_password: always
  become: true
  no_log: true
```

On Alpine this takes `ansible/modules/user.py`'s `BusyBox` code path, which runs
`chpasswd --encrypted` with `user:hash` on **stdin** — verified by reading
`BusyBox.modify_user()`, not by assuming. Nothing reaches `argv` on the target.

Then the half that actually matters:

```yaml
- name: Make sudo actually ask for a password
  ansible.builtin.replace:
    path: /etc/sudoers
    regexp: '^deploy[ \t]+ALL=\(ALL\)[ \t]+NOPASSWD:[ \t]*ALL[ \t]*$'
    replace: 'deploy ALL=(ALL) ALL'
    validate: 'visudo -cf %s'
  become: true
```

`validate` runs `visudo -cf` on a temporary copy **before** the file is moved into
place. Skip it and one bad regex locks root out of the machine. Here you could
still `docker exec` your way back in; on a real host you could not.

The first run works because sudo is still passwordless at that moment. Every run
after works because the become password was set as a fact two tasks earlier. The
play is idempotent from either state.

---

### 4.3 Rotation order, and the lockout it causes

`./scripts/configure-phase3.sh --rotate` writes a new KV version. The target
host does not find out. And because Phase 3 has already made sudo demand a
password, the next run fails at the first privileged task:

**EXPECTED OUTPUT**

```
TASK [Bootstrap python3 on the target (the image has none)] ********************
[ERROR]: Task failed: Incorrect sudo password
```

Read that carefully, because it is not a bug in sudo or in Ansible. **The
credential required to deliver the new credential is the old credential, and
rotating is what took it away.** Any rotation that invalidates the old secret
before every consumer has taken the new one produces exactly this, and in
production it produces it on hosts you cannot reach.

The fix is the rotation **window**, which is what every real rollover does:
accept old *and* new until every consumer has caught up, then stop accepting
old. KV v2 makes it almost free, because the previous version is still there.

| step | who | what |
|---|---|---|
| 1 | operator | `--rotate` writes version N. Version N-1 is still readable |
| 2 | PLAY 1 | fetches N **and** N-1 |
| 3 | PLAY 2 | probes sudo with N. Succeeds on a caught-up host, and the fallback never fires |
| 4 | PLAY 2 | if N is refused, retries with N-1 — *this host is mid-rotation* |
| 5 | PLAY 2 | `ansible.builtin.user` installs N's hash |
| 6 | PLAY 2 | switches back to N and runs `sudo -k`, so the rest of the play genuinely exercises the new password rather than riding sudo's 15-minute timestamp cache |
| 7 | operator | once every host is on N, N-1 can be destroyed: `vault kv destroy -versions=N-1 secret/ansible/become` |

Step 6 is the one people forget. Without it the play appears to work and you
have proven nothing, because sudo never asked again.

If a host is outside the window entirely — it holds a password Vault no longer
remembers — no play can rescue it, and pretending otherwise is how you end up
with a fleet you cannot administer. The play says so and names the out-of-band
route, which in this lab is `docker restart vault-lab-ssh-target` (the image
re-appends `NOPASSWD` on every start) and in production is your console, your
hypervisor, or your hands. **Keeping one authentication path that does not
depend on the secret you are rotating is not a lab shortcut. It is the design.**

---

## 5. One play, one login

### 5.1 The measurement

A lookup is a Jinja expression, and Jinja re-evaluates it every time the variable
is dereferenced. Each evaluation constructs a new Vault client and calls
`self.authenticator.authenticate(client)` — visible in
`plugins/lookup/vault_kv2_get.py`, which does it unconditionally inside `run()`.

I measured it rather than reasoning about it, with a lookup plugin that appends a
line to a file on every call:

| Playbook shape | Lookup invocations |
|---|---|
| `vars: become_pw: "{{ lookup('countme') }}"`, 3 tasks use it | **3** |
| `set_fact: become_pw: "{{ lookup('countme') }}"`, 3 tasks use it | **1** |
| `vars:` form, 2 hosts in the play | **2** |

Three invocations against `secret_id_num_uses=1` means the second one fails:

**EXPECTED OUTPUT** — real output from a stub server returning Vault's own 400.
Byte-identical on ansible-core 2.19.12 and 2.21.2

```
TASK [Authenticate to Vault — the ONE AppRole login of this run] ***************
[ERROR]: Task failed: Module failed: invalid role or secret ID, on post
http://127.0.0.1:8200/v1/auth/approle/login
fatal: [localhost]: FAILED! => {"censored": "the output has been hidden due to the
fact that 'no_log: true' was specified for this result", "changed": false}
```

Same failure mode as Phase 2's `terraform apply` without a plan file, arrived at
from a different direction.

### 5.2 The rule

> **One `source ./scripts/ansible-approle-env.sh` = one `ansible-playbook` run.**

`ansible/playbook.yml` performs exactly one `auth/approle/login`, in PLAY 1
task 2, and every later Vault call carries `auth_method: token`. Count them
yourself — every Vault task in that file has `auth_method:` on a visible line,
which is why they are written out longhand instead of hidden in `module_defaults`.

The audit log is the independent witness. `verify-phase3.sh` prints it:

```bash
vault read -format=json sys/internal/counters/activity >/dev/null   # not this
# this:
docker compose --profile prod exec -T vault sh -c 'tail -n 600 /vault/logs/audit.log' \
  | jq -c 'select(.type=="response" and .request.path=="auth/approle/login")
           | {time, policies: .response.auth.policies}' | grep ansible-policy
```

**EXPECTED OUTPUT** — one line per run, not one per task

```
{"time":"2026-08-22T14:02:11.884Z","policies":["ansible-policy","default"]}
{"time":"2026-08-22T14:07:45.219Z","policies":["ansible-policy","default"]}
```

A burst of these a second apart means a lookup is being re-evaluated somewhere.

### 5.3 Why not `secret_id_num_uses=0`

Because it converts a detection into silence. With `num_uses=1`, a SecretID that
leaks is either already spent — or, if the attacker gets to it first, **your next
run fails**, loudly, with the error above. With `num_uses=0` the attacker
authenticates as Ansible for the remaining TTL and every run of yours keeps
succeeding, so nothing anywhere tells you it happened.

If you genuinely need N logins per run, mint N SecretIDs. That is what
`verify-phase3.sh` does — `login_as()` mints a fresh one per role per invocation.

### 5.4 `--check` cannot prove Phase 3

`vault_login` in check mode does not log in; it returns
`{'auth': {'client_token': None}}`. So `make ansible-check` fetches nothing and
proves nothing. Useful for catching YAML and templating errors, useless as
evidence. `make ansible-check` says so when it finishes.

---

## 6. Lookup plugin or module?

Both are shipped: `ansible/playbook.yml` uses the modules,
`ansible/playbooks/lookup-variant.yml` does the identical work with lookups.

**Names verified against the installed collection, not from memory** — this is
the full plugin list in `community.hashi_vault` 7.1.0:

| Lookups | Modules |
|---|---|
| `hashi_vault`, `vault_kv1_get`, `vault_kv2_get`, `vault_read`, `vault_write`, `vault_login`, `vault_list`, `vault_token_create`, `vault_ansible_settings` | `vault_kv1_get`, `vault_kv2_get`, `vault_kv2_write`, `vault_kv2_delete`, `vault_read`, `vault_write`, `vault_login`, `vault_list`, `vault_token_create`, `vault_pki_generate_certificate`, plus 15 `vault_database_*` |

Note `hashi_vault` is the **legacy generic** lookup with no module counterpart:
it takes one crammed term string, needs `/data/` spelled out by hand for KV v2,
and selects a field with `:field`. It still works — `lookup-variant.yml` proves
both spellings return the same value — but prefer `vault_kv2_get` in anything new.

| | Lookup plugin | Module |
|---|---|---|
| **Where it runs** | always on the controller. Structurally cannot run on the target | on **whatever host the task targets**. In an `ssh_targets` play it runs *inside the container* unless you say `delegate_to: localhost` |
| **`hvac` needed on** | the controller only | whichever host it runs on — so a mis-targeted task needs `hvac` and Python inside your Alpine container, which has neither |
| **Network path** | controller → `127.0.0.1:8200`, which is your Vault | if mis-targeted, `127.0.0.1:8200` is the *container's* loopback — connection refused, and the error blames Vault |
| **Logins per use** | one per **evaluation**. Jinja decides how many that is (§5: measured 3 for a 3-task play) | one per **task**, per host. Countable by reading the file |
| **How you hide it** | `no_log` on the task that *consumes* the value; the lookup itself is an expression with no task of its own | `register` + `no_log: true` on the task, in one visible place |
| **Failure surface** | raises `AnsibleError` from inside templating, so it can surface inside an unrelated task's error text | a clean task failure with `msg`, which `failed_when`/`rescue` can act on |
| **`check_mode`** | not applicable | supported |

**This lab uses the module, in a play that targets `controller`.** The deciding
argument is §5: with `secret_id_num_uses=1` I need the number of authentications
to be a property of the *file*, not of how many times Jinja happens to dereference
a variable. A module task is one login and you can count them by reading the
playbook.

The honest counter-argument: a lookup can never accidentally execute on the
target, and the module can. That risk is real, and the mitigation is the reason
PLAY 1 exists as a separate play with `hosts: controller` rather than a handful of
`delegate_to: localhost` lines scattered through PLAY 2.

Move a Vault module task into the `ssh_targets` play and you get:

**EXPECTED OUTPUT**

```
TASK [Fetch the become password from Vault] ************************************
fatal: [vault-lab-ssh-target]: FAILED! => {"msg": "Failed to import the required
Python library (hvac) on vault-lab-ssh-target's Python /usr/bin/python3. ..."}
```

and if you install `hvac` in the container to "fix" it, the next error is a
connection refusal to `127.0.0.1:8200` — which is the container talking to
itself. Neither error mentions the actual mistake.

---

## 7. Every place a secret can reach disk in an Ansible run

Nine new numbered rows in `docs/threat-model.md` (21–29). Summary, with the
control and where it is asserted:

| # | Vector | Control | Asserted by |
|---|---|---|---|
| 21 | **Module payload** — `~/.ansible/tmp/ansible-local-*` on the controller and `~/.ansible/tmp/ansible-tmp-*/AnsiballZ_*.py` on the target contain every module **argument** | `pipelining = true` | `verify-all.sh` §B tamper check; `verify-phase3.sh` CHECK 6 counts leftovers |
| 22 | **A task without `no_log`** — results are printed in full at `-vvv` and in any CI log | `no_log: true` on every task that returns a Vault value | `leak-demo.yml` is the control group |
| 23 | **`ANSIBLE_LOG_PATH`** — appends every task result in cleartext, forever, and **overrides `ansible.cfg`** | `log_path` absent from `ansible.cfg`; the env var checked at runtime | `verify-phase3.sh` CHECK 6 **fails** if either is set |
| 24 | **Fact cache** — `no_log` hides display, not storage; a `cacheable: true` fact is written to disk | `fact_caching = memory`, and no `set_fact` in this repo is cacheable | `verify-all.sh` §B, `verify-phase3.sh` CHECK 6 |
| 25 | **`.retry` files** — a list of your failed hosts, committed by a lazy `git add -A` | `retry_files_enabled = false`; `*.retry` gitignored **and** now hook-blocked | CHECK 6 |
| 26 | **ControlMaster sockets** in `~/.ansible/cp` — an already-authenticated channel, reusable with no key | `ControlPersist=10s` instead of the default 60s | `make ansible-facts`, CHECK 6 |
| 27 | **The fact after the play** — not written anywhere, but live in the process heap, which WSL2 can page to swap | nothing cacheable; PLAY 3 revokes the token; row 6's `swap=0` is the real control | — |
| 28 | **The private key in the agent** — never a file, but agent memory is readable by the same UID and by root | `ssh-add -t 900`, PLAY 3's `ssh-add -D`, a throwaway agent | CHECK 5 greps for `BEGIN OPENSSH ... PRIVATE KEY` |
| 29 | **The hash in `/etc/shadow`** — necessarily on the target; readable by anyone in the `docker` group | 32 random alphanumerics; **not** in `docker inspect`, which is why `USER_PASSWORD` stayed out of `docker_container.env` | CHECK 3 compares it to Vault byte for byte |

### 7.1 `pipelining` — the measurement

This is the one setting that turns "the secret never touches disk" from a claim
into a fact. Same task, same secret, `-vvv`, ansible-core 2.19.12:

**EXPECTED OUTPUT** — `pipelining = false` (ansible's default), core 2.21.2

```
<127.0.0.1> EXEC /bin/sh -c 'echo ~saif'
<127.0.0.1> EXEC /bin/sh -c '( umask 77 && mkdir -p "` echo /home/saif/.ansible/tmp `"&& mkdir "` echo /home/saif/.ansible/tmp/ansible-tmp-1787451434.921977-8038-96498885838005 `" && echo ansible-tmp-... )'
<127.0.0.1> PUT /home/saif/.ansible/tmp/ansible-local-8031jon330z9/tmpyelyek_4 TO /home/saif/.ansible/tmp/ansible-tmp-1787451434.921977-8038-96498885838005/AnsiballZ_vault_kv2_get.py
<127.0.0.1> EXEC /bin/sh -c 'chmod u+rwx ... AnsiballZ_vault_kv2_get.py'
<127.0.0.1> EXEC /bin/sh -c '/home/saif/.local/share/pipx/venvs/ansible/bin/python ... AnsiballZ_vault_kv2_get.py'
<127.0.0.1> EXEC /bin/sh -c 'rm -f -r /home/saif/.ansible/tmp/ansible-tmp-... > /dev/null 2>&1'
```

**EXPECTED OUTPUT** — `pipelining = true` (this repo), core 2.21.2

```
<127.0.0.1> ESTABLISH LOCAL CONNECTION FOR USER: saif
<127.0.0.1> EXEC /bin/sh -c /home/saif/.local/share/pipx/venvs/ansible/bin/python
```

On 2.19 the second block also prints a literal `Pipelining is enabled.` line and
appends `&& sleep 0`; 2.20 removed both. **Do not look for that line on your
version — look for the absence of any `PUT`.** That is the whole check, and it
is version-independent.

`AnsiballZ_vault_kv2_get.py` carries the module's arguments — which for the
`ssh-add` task is the private key itself. With pipelining off it is a real file
on both machines, removed afterwards with plain `rm -f -r`, not `shred`. With
pipelining on the file never exists.

Requirement: `requiretty` must not be set in the target's sudoers. Alpine does not
set it. If yours does, the symptom is `sudo: sorry, you must have a tty to run sudo`.

### 7.2 What happens to the fact after the play

`set_fact` without `cacheable: true` writes nothing anywhere. The value lives in
the `ansible-playbook` process's memory and dies when the process exits — no file,
no cache, no `~/.ansible` artefact.

Three caveats, and they are the reason the answer is not simply "it disappears":

1. **While the process lives, so does the value**, in a heap the kernel may page
   to the WSL2 swap file. Threat-model row 6; the control is still `swap=0`.
2. **Any later task that templates it without `no_log` re-exposes it.** The fact
   is not "protected" — the *tasks* are. `no_log` is per-task and does not follow
   the data.
3. **`cacheable: true` would change everything.** It writes the fact through the
   cache plugin, and `no_log` has no reach there at all. No `set_fact` in this
   repo sets it, and `verify-all.sh` fails if `fact_caching` stops being `memory`.

Run `make ansible-facts` after a play. Every number it prints should be `0`.

---

### 7.3 What pipelining does NOT do

Row 21 is about the AnsiballZ **payload** — the module code plus its
arguments. `pipelining = true` removes that file, and only that file. A
module is still free to create its own working file on the target, and some
must:

```
[WARNING]: Module remote_tmp /root/.ansible/tmp did not exist and was created
with a mode of 0700, this may cause issues when running as another user.
```

That is `ansible.builtin.replace` with `validate: 'visudo -cf %s'`. Validation
means "write a candidate file, run visudo against it, and only then move it
into place" — there is no way to do that without a file. `ansible.builtin.copy`
does the same for the stamp, via `atomic_move`.

So the accurate claim is narrower than "nothing touches the target's disk":

| | reaches `remote_tmp` on the target | secret? |
|---|---|---|
| module payload + arguments | **no** — piped to the interpreter (row 21) | would be |
| `replace` validation copy of `/etc/sudoers` | yes, `0700` dir, removed after | no |
| `copy` staging of `/etc/vault-lab-phase3.stamp` | yes, `0700` dir, removed after | no, by design |
| the become password | **no** — `sudo -S` reads it from the process's stdin | yes |
| the password hash | **no** — `chpasswd --encrypted` reads it from stdin | yes |
| the SSH private key | **no** — never leaves the controller | yes |

**Nothing in the "secret" column touches the target's disk.** That is not luck:
the stamp's content was chosen to be non-confidential precisely so the one task
that *must* stage a file has nothing worth staging. Design the file-writing
tasks to carry no secret, and the ones that carry secrets to need no file.

The warning itself is benign here — `/root/.ansible/tmp` did not exist, root
created it `0700`, and it will not appear again. It matters only when several
different `become` users share a controller-chosen tmp path.

## 8. Ansible Vault flat files vs HashiCorp Vault runtime lookup

| | `ansible-vault` encrypted file | HashiCorp Vault runtime lookup |
|---|---|---|
| **Where the secret is at rest** | in your git repository, AES-256 encrypted, replicated to every clone and every CI runner forever | in Vault's encrypted storage on one host. The repo contains a *path*, not a value — `grep -r` over this repo finds nothing |
| **What one stolen artifact gives an attacker** | the vault password (or `--vault-password-file`) decrypts **every** secret in every encrypted file, at any time, offline, with no network and no log entry | a SecretID: single-use, 10-minute TTL, and it only mints a token scoped to `ansible-policy`. It cannot read `database/creds/terraform`, and using it burns it |
| **Rotation** | edit, re-encrypt, commit, merge, redeploy — and every historical commit still holds the old value, decryptable with the old password | `./scripts/configure-phase3.sh --rotate` writes a new KV version. Nothing in git changes, because nothing in git ever held it |
| **Revoking access from one operator** | change the vault password and re-encrypt every file — *and* rotate every secret, because they already have a copy | `vault token revoke` / disable the AppRole. Effective immediately, for that identity only, and it does not touch anyone else |
| **Audit trail** | none. Decryption is a local operation; nothing anywhere records that a secret was read | every read is one line in `/vault/logs/audit.log`: principal, path, timestamp, policy — and every *denial* too, which is the detection in §9.2 |
| **Least privilege granularity** | the file. Anyone who can decrypt one variable can decrypt every variable in that file — and in practice, in every file, because there is one password | the path. `ansible-policy` reads `ansible/become` and `ssh/deploy`; `tf-policy` reads neither. Proven by two must-fail checks in two phases |

**This is not a claim that `ansible-vault` is useless.** It has no server, no
unseal, no network dependency and no operational cost, and for a solo repo with
one low-value secret that is a reasonable trade. What it cannot do is expire,
revoke, audit, or scope — and those four are the entire content of Phase 3. The
honest framing for the report is *"the same secret, with and without a
revocation story"*, not *"the wrong way and the right way"*.

One thing worth saying out loud: `ansible-vault`'s failure mode is **quiet**. A
leaked vault password produces no error anywhere, ever. A leaked SecretID produces
a failed run — an alert, not a silence.

---

## 9. Verification

```bash
make verify3        # six checks, CHECK 2 must fail
make verify-all     # all three phases, one exit code
```

### 9.1 `-vvv`: the same secret, leaked and protected

`make ansible-leak` runs the same `vault_kv2_get` twice in one play — once
without `no_log`, once with — so the contrast is a single screenshot.

**EXPECTED OUTPUT** — captured from **ansible-core 2.21.2**, your version,
against a stub server. The three redacted values print in full on a real run.

```
TASK [LEAKS — vault_kv2_get with no_log OFF] ***********************************
Using module file .../community/hashi_vault/plugins/modules/vault_kv2_get.py
<127.0.0.1> ESTABLISH LOCAL CONNECTION FOR USER: saif
<127.0.0.1> EXEC /bin/sh -c /home/saif/.local/share/pipx/venvs/ansible/bin/python
ok: [localhost] => {
    "changed": false,
    "data": {
        "data": {
            "password": "<32 random alphanumerics, printed in full>",
            "password_hash": "$6$<16-char salt>$<86-char hash>",
            "salt": "<16-char salt>",
            "username": "deploy"
        },
        "metadata": { "created_time": "...", "destroyed": false, "version": 1 }
    },
    "metadata": { "created_time": "...", "destroyed": false, "version": 1 },
    "raw": {
        "data": {
            "data": {
                "password": "<32 random alphanumerics, printed in full>",
                "password_hash": "$6$<16-char salt>$<86-char hash>",
                "salt": "<16-char salt>",
                "username": "deploy"
            },
            "metadata": { "created_time": "...", "destroyed": false, "version": 1 }
        }
    },
    "secret": {
        "password": "<32 random alphanumerics, printed in full>",
        "password_hash": "$6$<16-char salt>$<86-char hash>",
        "salt": "<16-char salt>",
        "username": "deploy"
    }
}

TASK [LEAKS — the debug task you told yourself you would delete] ***************
ok: [localhost] => {
    "leaky_secret.secret": {
        "password": "<32 random alphanumerics, printed in full>",
        "password_hash": "$6$<16-char salt>$<86-char hash>",
        "salt": "<16-char salt>",
        "username": "deploy"
    }
}

TASK [PROTECTED — the identical read WITH no_log] ******************************
Using module file .../community/hashi_vault/plugins/modules/vault_kv2_get.py
<127.0.0.1> ESTABLISH LOCAL CONNECTION FOR USER: saif
<127.0.0.1> EXEC /bin/sh -c /home/saif/.local/share/pipx/venvs/ansible/bin/python
ok: [localhost] => {
    "censored": "the output has been hidden due to the fact that 'no_log: true' was specified for this result",
    "changed": false
}
```

Count the copies in the first task: `data.data`, `raw.data.data` and `secret`
are the *same* password three times, because `vault_kv2_get` returns the value
at three levels of nesting for convenience. One missing `no_log` prints it three
times, then the `debug` task prints it a fourth. One line removes all four.

The values above are shown as `<placeholders>` **in this document only**. A real
run prints them — that is the point of the demo — but `.gitleaks.toml`
deliberately does not allowlist `docs/`, so a real-looking secret in a write-up
trips the pre-commit gate. The screenshot has the real values; the repository
does not.

### 9.1.1 Arguments vs results — and why you cannot see it on 2.21 by default

I had this backwards on the first pass and the measurement corrected me.
`community.hashi_vault` marks `secret_id`, `token` and `password` `no_log=True`
in its **own argspec**, so credentials going *in* were already redacted before
task-level `no_log` did anything. `role_id` was printed, correctly — it is an
identifier, not a credential.

> Argspec `no_log` covers arguments. Task `no_log` covers results.
> Only the first one is automatic.

On **2.19** you could watch that happen: the `invocation.module_args` block was
printed at `-vvv`. On **2.20+ it is gone entirely** — not hidden, not present.
`INJECT_INVOCATION` (env `ANSIBLE_INJECT_INVOCATION`, ini `inject_invocation`)
defaults to `False`, so module arguments never reach the task result at all.
That is a genuine hardening and worth saying so in the report.

To see the mechanism on your version, opt back in for one run:

```bash
cd ansible && ANSIBLE_INJECT_INVOCATION=1 ansible-playbook -vvv playbooks/leak-demo.yml
```

**EXPECTED OUTPUT** — ansible-core 2.21.2 with `ANSIBLE_INJECT_INVOCATION=1`

```
TASK [LEAKS — vault_login with no_log OFF (watch client_token at -vvv)] ********
changed: [localhost] => {
    "changed": true,
    "invocation": {
        "module_args": {
            "auth_method": "approle",
            "role_id": "<the RoleID, printed — it is an identifier>",
            "secret_id": "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER",
            "token": null,
            "token_validate": true,
            "url": "http://127.0.0.1:8200"
        }
    },
    "login": {
        "auth": {
            "client_token": "<a live 60-minute Vault token, in full>",
            "lease_duration": 3600,
            "policies": ["ansible-policy", "default"],
            "renewable": true
        }
    }
}
```

`secret_id` redacted by the argspec; `client_token` printed in full because it
is a **result**. That single screenshot is the whole lesson.

Then clean up, and treat it as a disclosure:

```bash
make ansible-leak-clean
./scripts/configure-phase3.sh --rotate && make ansible-run
```

### 9.2 The command that MUST fail

```bash
make ansible-deny
```

It sources `./scripts/ansible-approle-env.sh terraform` — the **terraform**
AppRole, a legitimate machine identity in this lab — and runs
`ansible/playbooks/deny-demo.yml`, which asks Vault for the sudo password.

The login **succeeds**: `auth/approle/login` is unauthenticated by design, and
anyone holding a valid RoleID and SecretID gets a token. The read is what fails.
Authentication is not authorisation, and that distinction is the whole play.

**EXPECTED OUTPUT** — byte-identical on ansible-core 2.19.12 and 2.21.2

```
TASK [Confirm the token really is the terraform role] **************************
ok: [localhost] => {
    "msg": "authenticated, token policies = default,tf-policy"
}

TASK [MUST FAIL — read the become password with the terraform token] ***********
[ERROR]: Task failed: Module failed: Forbidden: Permission Denied to path
['ansible/become'].
fatal: [localhost]: FAILED! => {"censored": "the output has been hidden due to the
fact that 'no_log: true' was specified for this result", "changed": false}

PLAY RECAP *********************************************************************
localhost                  : ok=3    changed=1    unreachable=0    failed=1

PASS — denied with 403, as designed.
```

The exact string, from `plugins/modules/vault_kv2_get.py`:

```python
except hvac_exceptions.Forbidden as e:
    module.fail_json(msg="Forbidden: Permission Denied to path ['%s']." % path, ...)
```

The same denial through the CLI, which `verify-phase3.sh` CHECK 2 runs:

**EXPECTED OUTPUT**

```
  CHECK 2 — terraform reads the BECOME PASSWORD  (MUST FAIL)
    Error reading secret/data/ansible/become: Error making API request.

    URL: GET http://127.0.0.1:8200/v1/secret/data/ansible/become
    Code: 403. Errors:

    * 1 error occurred:
    	* permission denied

    exit code: 2
  PASS  denied with 403 permission denied — the become password is Ansible's alone
```

And the same event as your SOC would see it:

**EXPECTED OUTPUT**

```
{"time":"2026-08-22T14:11:03.442Z","path":"secret/data/ansible/become",
 "policies":["default","tf-policy"],"error":"1 error occurred:\n\t* permission denied\n\n"}
```

That JSON line is the detection rule: **a machine identity reaching outside its
own scope.** In production it is a higher-fidelity alert than most IDS signatures,
because a correctly configured pipeline never produces one.

### 9.3 The rest of `verify-phase3.sh`

| Check | Proves |
|---|---|
| 1 | the ansible AppRole reads `secret/ansible/become`, and the record has `username`, `password` and a `$6$` `password_hash` |
| 2 | **MUST FAIL** — the terraform AppRole gets 403 on the same path |
| 3 | the hash in the target's `/etc/shadow` is **byte-identical** to Vault's `password_hash` — so Ansible set it, not `docker inspect`, not you |
| 4 | `sudo -k -n /bin/true` inside the container **fails** with *a password is required*, there are **0** `NOPASSWD` rules left, and `/etc/vault-lab-phase3.stamp` exists — a privileged write that only the Vault password could have authorised |
| 5 | the key from Vault loads into a throwaway agent and logs in over SSH, and no file under the repo, `~/.ansible` or `~/.vault-lab` contains `BEGIN OPENSSH ... PRIVATE KEY` |
| 6 | the live become password appears in **no** file under the repo or `~/.ansible` (grep pattern fed on stdin, never in `argv`), and the counts for `.retry`, `ansible*.log`, fact caches, `AnsiballZ_*` leftovers and control sockets are all `0` |

**A detector that spells out its own signature will find itself.** CHECK 5
first searched for the phrase `BEGIN OPENSSH ... KEY` and matched three files —
`verify-phase3.sh`, this document, and `threat-model.md` — the three places that
*describe* the check. A clean repository failed.

The obvious fix, "match the longer PEM delimiter instead", failed the same way
the moment the fix was documented: the new comment and this paragraph both
contained the longer string. A bigger literal buys you one round.

CHECK 5 now **assembles** its pattern at run time from two fragments, so the
complete signature exists in no file the scan reads. It runs two greps — the
delimiter anywhere in a file, which catches a key embedded in a log as an
escaped one-line JSON string, and the delimiter alone on its own line, which is
what the first line of a real key file looks like. Nothing is exempted, not even
the documentation, because a key pasted into a write-up is still a key.

**It happened three times in one afternoon, and the third one had teeth.**
Round one: CHECK 5 searched for a phrase and found its own source. Round two:
the fix's comment spelled out the longer signature, so the fixed check found the
fix. Round three: `pre-commit`'s own `detect-private-key` hook — which
substring-matches a blacklist against file content — matched the comment *and*
the two documents, and refused the commit. A control designed to stop key
material was stopped by a document *about* key material.

The right response to round three was not to disable the hook or add an
exclusion. It was to write the phrase differently in prose, and to add a check
to `verify-all.sh` section B that scans exactly what `git add -A` would stage,
so the failure shows up in `make verify-static` rather than as a mysterious
blocked commit. That check assembles its own markers, for the obvious reason.

Three rounds of the same mistake is not three mistakes. It is one: **a literal
signature and the documentation of that signature cannot live in the same
scanned tree.** Assemble the pattern, scope the scan to what can actually be
committed, and never fix a false positive by narrowing what the control looks at.

That last point is the one worth taking to an interview. The tempting fix is an
allowlist — "ignore `docs/`" — and it is wrong: it blinds the check to the exact
place a careless copy-paste lands. Assemble the signature, exempt nothing, and
match the artefact rather than the vocabulary. A signature broad enough to match
*discussion* of the thing will fire on your runbooks, your tickets and your wiki,
and every one of those alerts teaches somebody to ignore the next one.

CHECKs 3, 4 and the login half of 5 **skip** if the target container is not
running, because Terraform owns that container and its absence is a Phase 2 state,
not a Phase 3 failure. They **fail** if it *is* running but unconfigured — because
a host that exists and has not been hardened is exactly the thing this phase is
supposed to catch.

---

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `make: *** No rule to make target 'ansible-deps'.  Stop.` | The Phase 3 archive has not been extracted. Your `Makefile` is still the Phase 2 one. `cd ansible` works anyway because that directory has existed as an empty skeleton since Phase 1, which makes it look like the merge landed | Do §13 steps 1–5 **before** step 6. Confirm with `grep -c ansible-deps Makefile` — it must print `1`, not `0` |
| `pipx install` prints a wall of `⚠️  File exists at ~/.local/bin/ansible and points to .../venvs/ansible/bin/ansible, not .../venvs/ansible-core/bin/ansible. Not modifying.` | `ansible` and `ansible-core` are different PyPI packages, so pipx makes a venv per package and then refuses to steal the shims from the one that got there first. You now have two cores installed and only one on `PATH` — and `pipx inject` may have gone into the other one | See §2 Case 3. `readlink -f ~/.local/bin/ansible` names the winner; `pipx uninstall <the other>` removes the loser. Then re-verify with the three commands in §2 — the venv name in `ansible --version`'s `python version` line must be the venv you injected `hvac` into |
| `Forbidden: Permission Denied to path ['ansible/become'].` on a run you expected to work | The token was minted **before** `configure-phase3.sh` applied the new policy. A Vault token carries a frozen copy of its policies; re-writing the policy does not upgrade tokens already issued | `source ./scripts/ansible-approle-env.sh` again to mint a fresh SecretID and a fresh token. Confirm the live policy first: `vault policy read ansible-policy \| grep become` — if that is empty, the file was edited but never applied: `./scripts/configure-phase3.sh` |
| `Error making API request … URL: PUT https://127.0.0.1:8200/v1/…` — note the **https** — or `http: server gave HTTP response to HTTPS client` | The hashicorp `.deb` drops `/etc/profile.d/vault.sh` setting `VAULT_ADDR=https://127.0.0.1:8200` for its own systemd server. Any shell that read your profile inherits it, and the lab's listener is plaintext | The lab scripts hard-set `VAULT_ADDR` and print a warning (`warn_inherited_addr`), so this only bites bare `vault` commands and anything reading the env directly. In that shell: `export VAULT_ADDR=http://127.0.0.1:8200`. Permanently: `sudo systemctl mask vault` and remove that profile drop-in. Never let a lab script inherit `VAULT_ADDR` — [`feedback: WSL2 gotcha #2`] |
| `Failed to import the required Python library (hvac) on <host>'s Python /usr/bin/python3` | `hvac` is not installed **in the interpreter ansible-core runs on**. With `pipx` that is a venv python, never the `python3` on your `$PATH`, so a system-wide `pip install hvac` changes nothing | `pipx inject ansible-core hvac`. Then confirm with the one-liner in §2 — do not trust `python3 -c 'import hvac'` from your shell, it is asking the wrong interpreter. If the message names the **container's** python, your Vault task is running on the target: see the last row of this table |
| `[ERROR]: Task failed: Module failed: invalid role or secret ID, on post http://127.0.0.1:8200/v1/auth/approle/login` | The SecretID was already used (`secret_id_num_uses=1`) or is older than 10 minutes (`secret_id_ttl=10m`). Two `make ansible-run`s from one `source` do this every time | `source ./scripts/ansible-approle-env.sh` again — one source, one run. If it fails on the **first** run of a fresh source, a lookup is being re-evaluated: check for a Vault `lookup()` in a play-level `vars:` block (§5) |
| `Host key verification failed` on the first connection, or `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!` after `make tf-destroy && make tf-apply` | The container generates fresh SSH host keys when it is recreated, and Phase 2 gives it no volume for `/config/ssh_host_keys`. `StrictHostKeyChecking=accept-new` trusts an unknown key once but correctly **refuses** a changed one | `ssh-keygen -R '[127.0.0.1]:2222' -f ~/.vault-lab/known_hosts`, then re-run. The lab keeps its own `known_hosts` in `~/.vault-lab/` precisely so this cannot damage your real one. Do **not** "fix" it with `host_key_checking = False` — that turns off the half of the control that matters |
| `sudo: a password is required` where you did not expect it, on a task that used to work | Correct behaviour after PLAY 2 hardened `/etc/sudoers` — you are running something outside Ansible, or with no `ansible_become_password` set | Inside Ansible: `source ./scripts/ansible-approle-env.sh && make ansible-run`, which fetches the password. By hand: `docker exec -it vault-lab-ssh-target su - deploy`, then `sudo -v` and paste the value from `vault kv get -field=password secret/ansible/become` |
| CHECK 4 says **sudo is STILL PASSWORDLESS** on a run that passed yesterday | The container restarted. The image's init appends `deploy ALL=(ALL) NOPASSWD: ALL` on **every** start, and Terraform sets `restart = "unless-stopped"`, so a WSL reboot does it too | Re-run `make ansible-run`. This is drift, not a bug; CHECK 4 is the compliance run that detects it. §0.B |
| `/bin/sh: python3: not found`, or `The module failed to execute correctly, you probably need to set the interpreter` | The target image is Alpine and ships no Python. PLAY 2 task 2 installs it with `ansible.builtin.raw`, but that needs outbound network from the container, and a `docker rm` undoes it | Check the container can reach the internet: `docker exec vault-lab-ssh-target apk update`. If your network blocks it, `docker exec vault-lab-ssh-target apk add --no-cache python3` from a machine that can, or bake it into the image |
| The playbook runs but none of the `ansible.cfg` settings apply — `-vvv` shows no `Pipelining is enabled.` line | `ansible-playbook` reads `ansible.cfg` from the **current working directory**. Running it from the repo root silently uses ansible's defaults. A config file in a **world-writable** directory is also ignored, with no error | Always `cd ansible` first — every Makefile target does. Confirm with `cd ansible && ansible-config dump --only-changed`; if it prints nothing, check `ls -ld .` |
| Vault tasks fail against `127.0.0.1:8200` with *connection refused*, and the host in the error is `vault-lab-ssh-target` | A `community.hashi_vault` **module** was put in the `ssh_targets` play. Modules run on the host the task targets, so `127.0.0.1` is the container's own loopback | Move it into PLAY 1 (`hosts: controller`) or add `delegate_to: localhost`. §6 |
| `ERROR! couldn't resolve module/action 'community.hashi_vault.vault_login'` | The collection is not installed, or it is installed somewhere `collections_path` does not point at | `make ansible-deps`, then `cd ansible && ansible-galaxy collection list community.hashi_vault`. If `ansible-galaxy` itself errors about Ansible versions, your ansible-core is 2.16 from apt — §2 |
| `chpasswd: unrecognized option '--encrypted'`, or the `user` task fails on the target | An unusual BusyBox build without the `shadow` package. The linuxserver base image installs `shadow`, so this should not happen — if it does, the assumption behind §4.2 is wrong on your image | Check: `docker exec vault-lab-ssh-target sh -c 'which chpasswd; chpasswd --help 2>&1 \| head -3'`. If `--encrypted` is genuinely absent, `apk add shadow` in the container and re-run. Tell me and I will rewrite that task |

---

## 11. Screenshot this

For the internship report — in this order, they tell the whole story:

1. **`vault policy read ansible-policy`** with the `PHASE 3 - added` block visible.
   Nine paths, all `read`, no `create`, no `update`. *"Ansible can use its sudo
   password and cannot change it."*
2. **`make ansible-run` finishing**, with PLAY 1's summary block showing
   `approle logins : 1` and `private key : in ssh-agent for 900s, never written
   to disk`, and PLAY 2's `sudo -n : refused, rc=1`.
3. **`make ansible-deny`** — the full failure, ending with
   `PASS — denied with 403, as designed.` Include the two tasks above it, so the
   *authentication succeeded and authorisation did not* distinction is visible.
4. **`make ansible-leak` at `-vvv`, side by side with the protected task.** One
   screenshot containing the cleartext password *three times* (`data.data`,
   `raw.data.data`, `secret`) and the `censored:` line a few lines below.
   Then a second, smaller one:
   `cd ansible && ANSIBLE_INJECT_INVOCATION=1 ansible-playbook -vvv playbooks/leak-demo.yml`
   showing `"secret_id": "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"` next to a
   `client_token` printed in full. Caption it *"argspec no_log protects
   arguments, task no_log protects results"* — and mention that 2.20+ drops the
   `invocation` block entirely by default, which is why the flag is needed. §9.1.1
5. **The audit log** for the denial (§9.2) and the `auth/approle/login` count
   (§5.2). Two JSON lines. Caption: *"a machine identity reaching outside its
   scope, and a run that authenticates exactly once."*
6. **`verify-phase3.sh` CHECK 3** — the hash on the host is byte-identical to the
   one in Vault. This is the proof that Ansible set the password, not Docker and
   not you.
7. **`verify-phase3.sh` CHECK 5 and CHECK 6** — `no OpenSSH private key in the
   repo, ~/.ansible or ~/.vault-lab` and `the live become password appears in NO
   file`. The negative results are the deliverable.
8. **`make verify-all` exiting 0 across A–H**, with the summary line
   (`N passed  0 failed`) and the `EVERYTHING VERIFIED — Phases 1, 2 and 3 are
   complete` banner.
9. **`git log --oneline` and `git status`** showing a clean tree with all three
   phases tagged, and **`make scan`** output if you have installed `gitleaks`.
10. Optional but strong: **`docker inspect vault-lab-ssh-target \| grep -i
    password`** returning nothing. The absence is the point — that is where the
    sudo password would have been if Phase 2 had taken the easy route.

---

## 12. Lab vs production — where this would not survive

Say these out loud in the interview before anyone asks.

| This lab | Production |
|---|---|
| One AppRole SecretID handed over by a shell script you ran yourself | Workload identity — Kubernetes ServiceAccount, AWS IAM, GCP, SPIFFE. Nothing is handed over; the platform attests to who the caller is. AppRole is the fallback for *"there is no platform"*, and its SecretID-delivery problem is genuinely unsolved in the general case |
| A private SSH key held in Vault and loaded into an agent | An SSH certificate authority (`vault write ssh-client-signer/sign/...`) issuing 5-minute certificates. There is then no long-lived private key to protect, and revocation is *"stop signing"* rather than *"go and remove a key from every host"* |
| A static sudo password in KV | Ideally no interactive sudo at all: a task-scoped, signed, expiring authorisation. If a password must exist, it is per-host and rotated by a scheduled run, not one value shared by a fleet |
| `secret_id_ttl=10m`, `secret_id_num_uses=1` | The same, plus `secret_id_bound_cidrs` and `token_bound_cidrs` so a stolen SecretID is useless from anywhere but the runner subnet |
| Plaintext HTTP on loopback | TLS with a pinned CA. Every token in this lab crosses the wire in the clear; it is acceptable *only* because nothing but this host can reach port 8200 |
| The audit log is a file in a container that nobody reads | Forwarded to a SIEM, with an alert on `error != null` for any machine identity. §9.2's JSON line is the rule |
| `ssh-agent` on the operator's laptop | The agent runs on an ephemeral CI runner destroyed after the job, so "the key is in memory" means memory that ceases to exist |
| `StrictHostKeyChecking=accept-new` (trust on first use) | Host keys signed by the same SSH CA and verified with `@cert-authority`. TOFU is a lab convenience and an audit finding |
| The target re-opens its NOPASSWD hole on every restart | Immutable images; drift detected by a scheduled compliance run and remediated by replacing the host, not by re-running a play |
| `python3` installed into the target at runtime with `raw` | Part of the golden image. A host that needs `raw` to bootstrap itself is a host your image pipeline failed to cover |

---

## 13. Run this in WSL

> **This is the checklist of the first installation, in August 2026.** It
> copies files from the laptop's D: drive. They are not in this repository and
> nobody needs them: what they installed is already here. To build the lab, use
> the README or `./tools/lab.sh week3`.

Nothing below needs Windows. Run it all in the WSL2 Ubuntu shell.

```bash
# ── 1. Get the archive in, and check it is intact ─────────────────
cd ~
cp /mnt/d/"Trusted Secrets Pipeline"/vault-iac-lab-phase3.tar.gz ~/
sha256sum ~/vault-iac-lab-phase3.tar.gz     # compare with the recorded checksum

# ── 2. Back up what you have, so a bad merge is one command away ──
tar -czf ~/vault-iac-lab-pre-phase3.tar.gz -C ~ vault-iac-lab
cd ~/vault-iac-lab && git status --short && git log --oneline -3

# ── 3. Extract over the repo and restore the exec bits ────────────
tar -xzf ~/vault-iac-lab-phase3.tar.gz -C ~
chmod +x ~/vault-iac-lab/scripts/*.sh

# ── 4. Review every change before you accept any of it ────────────
cd ~/vault-iac-lab
git status
git diff --stat
git diff vault/ansible-policy.hcl scripts/lib/common.sh .pre-commit-config.yaml
#   expect exactly 7 modified files and 12 new ones (11 + phase3-manifest.sha256).

# ── 5. File-level checks. No Docker, no Vault needed ──────────────
sha256sum -c phase3-manifest.sha256 | grep -v ': OK$' || echo "manifest clean"
make verify-static

# ── 6. Install Ansible. apt's version is too old — use pipx ───────
#   LOOK FIRST. pipx makes one venv per PACKAGE, and `ansible` and
#   `ansible-core` are different packages. Installing the second one leaves
#   you with two cores and shims pointing at only one of them. §2.
pipx list | grep -E 'package (ansible|ansible-core)'

#   nothing listed:
sudo apt-get update && sudo apt-get install -y pipx
pipx install ansible-core && pipx inject ansible-core hvac && pipx ensurepath
#   "package ansible" already listed  ->  keep it, inject into IT:
pipx inject ansible hvac
#   both listed  ->  keep whichever owns the shim, drop the other:
readlink -f ~/.local/bin/ansible
pipx uninstall ansible-core          # example: if "ansible" is the winner

#   open a NEW shell here, then:
cd ~/vault-iac-lab && ansible --version        # must be core >= 2.17
"$(ansible --version | grep 'python version' | sed -E 's/.*\((\/[^)]*)\)[[:space:]]*$/\1/')" \
  -c 'import importlib.metadata as m; print("hvac", m.version("hvac"))'
make ansible-deps

# ── 7. Bring the lab up and authenticate ─────────────────────────
./scripts/bootstrap.sh --auto-unseal
source ~/.vault-lab/env.sh

# ── 8. Create the Phase 3 secret with the OPERATOR token ─────────
make configure3
vault policy read ansible-policy | grep -A2 'ansible/become'

# ── 9. Make sure the target host exists (Phase 2 owns it) ────────
docker ps --filter name=vault-lab-ssh-target
#   if it is not there:
#     make tf-plan && make tf-apply && make tf-clean-leases

# ── 10. The run itself. ONE source, ONE playbook ─────────────────
source ./scripts/ansible-approle-env.sh
make ansible-run

# ── 11. Verify Phase 3 on its own ────────────────────────────────
make verify3

# ── 12. The must-fail. It is SUPPOSED to fail ────────────────────
make ansible-deny

# ── 13. The lookup variant, and the leak demo ────────────────────
source ./scripts/ansible-approle-env.sh && make ansible-lookup
make ansible-leak            # prints a LIVE secret — do not screen-share
make ansible-leak-clean
./scripts/configure-phase3.sh --rotate
source ./scripts/ansible-approle-env.sh && make ansible-run

# ── 14. Leave nothing running, then check the disk ───────────────
make ansible-agent-stop
make ansible-facts           # every number must be 0

# ── 15. THE GATE. This is the only status that counts ────────────
make verify-all ; echo "exit=$?"

# ── 16. Commit ───────────────────────────────────────────────────
git add -A
git commit -m "Phase 3 - Ansible runtime secret injection via AppRole"
git tag phase3-merged
```

**Stop here.** Keep the tail of step 15 — the `N passed / N failed` line and
the banner — and the output of any step that did not do what this document says
it would. Do not go on to Phase 4 until `make verify-all` exits 0.
