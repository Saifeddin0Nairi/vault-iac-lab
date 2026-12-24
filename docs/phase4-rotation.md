# Phase 4: Zero-Touch Credential Rotation

> **Scope of this document: Phase 4.1 only — the rotation model, the order, and
> the become password.** The SSH keypair, closing the rotation window, the
> operator identity and incident response are **4.2 and 4.3**. They append to
> this file by patch. See [Continued in 4.2](#continued-in-42) at the end.

Phases 1–3 proved that a credential can be *fetched* at run time and never
touch a disk. Phase 4 asks the harder question: **can it be replaced without
editing a single file, and can you prove the replacement arrived?**

Everything in this document was written against a lab that was green before it
started: `make verify-all` at 58 passed / 0 failed / 0 skipped, sections A–H,
`make scan` clean, tag `phase3-verified`.

**The output blocks were written before the first run.** Each of them is
labelled `EXPECTED OUTPUT`. What was validated at that point is listed in
[§3.9](#39-what-was-actually-validated).

---

## 0. Read this first: `make rotate` does something different now

`make rotate` used to be:

```make
rotate:
	./scripts/configure.sh --rotate
	./scripts/configure-phase2.sh
```

That writes a new `secret/db/creds`, a new `secret/ssh/deploy`, and repairs
`secret/ssh/deploy-pub` to match. All of it is correct, and all of it happens
**inside Vault**.

Nothing delivers the new *public* half to `vault-lab-ssh-target`. That host's
`authorized_keys` was written **once**, at container init, from
`docker_container.env`. So the moment that target finished, Ansible was holding
a private key the host had never seen:

```text
EXPECTED OUTPUT — what `make ansible-run` does after the OLD `make rotate`

PLAY [Phase 3 · PLAY 2 — configure the target with the Vault password] *********
fatal: [vault-lab-ssh-target]: UNREACHABLE! => {"changed": false,
  "msg": "Failed to connect to the host via ssh: deploy@127.0.0.1:
  Permission denied (publickey).", "unreachable": true}
```

That is **worse** than the Phase 3 lockout. Phase 3's failure got as far as
sudo and was recoverable by the rotation window. This one fails at SSH
authentication, and the window in `ansible/playbook.yml` covers the become
**password** — nothing covers the **key**.

So `make rotate` is now the ordered command:

```make
rotate:
	./scripts/rotate-and-verify.sh
```

and the old recipe survives **verbatim**, under a name that says what it does:

```bash
make rotate-keys-vault-only   # steps 1+2 of a key rotation. Touches no host.
```

It prints what it is about to leave behind, and what to do about it, before and
after it runs. It is a real step of the 4.2 sequence, so deleting it would have
been dishonest; leaving it named `rotate` would have been worse.

---

## 1. The rotation model — what actually rotates, and what does not

"Rotate the DB password" is ambiguous in this lab, and the obvious reading is
wrong. Three different things could be meant, and only one of them is a
credential you rotate by hand.

### 1.1 The three candidates

| Path | Kind | Who actually consumes it | Rotate it by hand? |
|---|---|---|---|
| `database/creds/terraform` | **dynamic**, 1h lease | `terraform/main.tf`, through `ephemeral "vault_database_secret"` | **No. Rotation is its steady state.** |
| `secret/db/creds` | **static** KV v2 | `terraform/insecure-demo/` **and nothing else** | Yes — but see §1.3 |
| `database/config/pg-appdb` | Vault's own PostgreSQL login as `vault_root` | Vault, and only Vault | Yes, with `rotate-root`. See §1.2 |

**`database/creds/terraform` needs no rotation demo, and saying otherwise would
be theatre.** There is no stored value to change. Every Terraform walk reads
that path, Vault mints a brand-new PostgreSQL role with a 1-hour lease, and the
Vault provider revokes the lease when the ephemeral resource closes — so the
login is already gone by the time `terraform apply` prints *Apply complete*.
Two `make tf-plan` runs a minute apart produce two different usernames and two
different passwords, and neither exists afterwards.

If you want to *show* that in the report, the demo is not a rotation command.
It is this, twice:

```bash
source ./scripts/tf-approle-env.sh
vault read -field=username database/creds/terraform      # note the name
vault list sys/leases/lookup/database/creds/terraform    # the lease Vault is tracking
vault lease revoke -prefix database/creds/terraform      # clean up after yourself
```

The username changes on every read. **That is the argument for dynamic
secrets:** the strongest rotation is the one nobody has to run.

`secret/db/creds` exists *because* of this. Phase 2 kept a static credential
deliberately so the lab has one secret it controls end to end, and so
`terraform/insecure-demo/` has something to leak into a state file as the
control group. `app_rw` is not a PostgreSQL role — nothing authenticates with
it. It is a value that exists to be rotated and to be leaked.

### 1.2 What `vault write -force database/rotate-root/pg-appdb` actually rotates

**The root credential, not any application credential.** It rewrites the
password of `vault_root` — the account **Vault itself** uses to log into
PostgreSQL in order to create and drop the dynamic roles.

What happens:

1. Vault generates a new password for the `username` on the connection.
2. It issues the plugin's root-rotation statement against PostgreSQL.
3. It stores the new password in its own storage.

**The new password is never returned to you and cannot be read back.**
`vault read database/config/pg-appdb` shows the username and never the
password. That is the design, not a limitation.

`scripts/configure-phase2.sh` already runs this once, immediately after
configuring the connection, so the throwaway bootstrap password is dead within
seconds. Running it again is the same operation, not a new capability.

**What breaks if you run it.** Nothing immediately: minting keeps working,
because Vault is the only thing that ever uses `vault_root`, and live dynamic
credentials keep their own passwords until their leases expire. The breakage is
*later* and it is one-directional:

> If Vault's storage is destroyed — or restored from a snapshot older than the
> rotation — while the `postgres-data` volume survives, `vault_root`'s password
> is lost **forever** and the connection can never be repaired from Vault.

The only recovery is:

```bash
./scripts/configure-phase2.sh --reconfigure-db
```

which sets a fresh bootstrap password over the **container's local socket** —
a path that exists only because the official image's `pg_hba` trusts it. On a
real database with no trusted local path, there is no recovery: you would be
holding a database whose superuser-adjacent account has a password nobody
knows. `configure-phase2.sh` already warns about this in exactly these words:

```text
[!] consequence: destroy Vault's storage without destroying the postgres volume and
[!] vault_root becomes unmanageable. Tear both down together, or re-run --reconfigure-db.
```

**Phase 4.1 does not run `rotate-root`.** It is documented because it is the
thing people mean when they say "rotate the database password", and because
knowing that it rotates *Vault's* credential rather than the application's is
the point.

### 1.3 Why `secret/db/creds` is not in 4.1 either

It is pull-only and completely safe to rotate — its single consumer reads it
fresh at plan time and there is nothing to push anywhere.

But **it is not separable.** `scripts/configure.sh --rotate` rewrites
`secret/db/creds` *and* `secret/ssh/deploy` in one call; there is no flag to
select one. So rotating the static database secret drags the SSH keypair along
with it, and the keypair is the dangerous one (§2.2). Both land in 4.2, which
will either add a selector to `configure.sh` or drive the key push.

---

## 2. Rotation order across three consumers

### 2.1 The order, as a table

| # | Secret | Consumer | How the consumer gets it | pull / **PUSH** | Safe on its own? | Sub-phase |
|---|---|---|---|---|---|---|
| — | `database/creds/terraform` | `terraform/main.tf` | minted per walk, ephemeral, revoked on close | self-rotating | n/a | never needed |
| 1 | `secret/db/creds` | `terraform/insecure-demo` only | data source, at plan time | pull | yes, but not separable from #2 | **4.2** |
| 2 | `secret/ssh/deploy` + `secret/ssh/deploy-pub` | Ansible reads the private half; **the host holds the public half** | Terraform writes `PUBLIC_KEY` into `docker_container.env`, applied at container init | **PUSH** | **no** | **4.2** |
| 3 | `secret/ansible/become` | the target's `/etc/shadow` | `ansible/playbook.yml` PLAY 2 | **PUSH** | **yes** — the window already exists | **4.1** |

And the full sequence, once 4.2 lands:

```text
 1  preflight            lab healthy, tree clean, record StartedAt
 2  BEFORE snapshot      versions + digests, no value read
 3  configure.sh --rotate            new db/creds + new ssh/deploy      [4.2]
 4  configure-phase2.sh              repair ssh/deploy-pub              [4.2]
 5  make tf-plan && make tf-apply    push the public key — REPLACES the container   [4.2]
 6  make tf-clean-leases             each walk leaked one 1h DB login   [4.2]
 7  ssh-keygen -R '[127.0.0.1]:2222' -f ~/.vault-lab/known_hosts        [4.2]
 8  configure-phase3.sh --rotate     new become password — window opens [4.1]
 9  ONE ansible-playbook run         delivers the new key auth AND the new password
10  AFTER snapshot, prove, then close the window                        [4.2]
```

### 2.2 Pull is free. Push is where the lockouts live.

A **pull** consumer re-reads the secret on its next run. Rotating it costs
nothing and strands nobody: the worst case is that a run started thirty seconds
before the rotation uses the old value, finishes, and the next one uses the new
one. `secret/db/creds` is like this.

A **push** consumer holds a *copy* of the secret in its own state, and that
copy only changes when something goes and changes it. `/etc/shadow` is a copy.
`authorized_keys` is a copy. For those, rotation is a two-part operation and
**the second part can fail**:

> The credential required to deliver the new credential is the old credential,
> and rotating is what took it away.

That is not a bug in sudo or in Ansible. It is what every rotation does when it
invalidates the old secret before the consumers have taken the new one, and in
production it does it to hosts nobody can reach.

### 2.3 Why the become password goes **after** the keys

Replacing the container — which pushing a new public key does, see 4.2 — runs
the image's init script, which does two things on **every** start:

```bash
USER_PASSWORD=${USER_PASSWORD:-$(< /dev/urandom tr -dc _A-Z-a-z-0-9 | head -c8)}
echo "${USER_NAME}:${USER_PASSWORD}" | chpasswd
...
echo "${USER_NAME} ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
```

Terraform deliberately leaves `USER_PASSWORD` unset, so a start **both**
re-opens passwordless sudo **and** overwrites the deploy password with a random
8-character value nobody holds.

So a become rotation performed *before* the container is replaced is simply
thrown away, and between the two operations the host sits holding a password no
one has. Keys first, become second, and **one** Ansible run at the end delivers
both.

### 2.4 The one thing that makes this survivable

`docker restart vault-lab-ssh-target` re-opens passwordless sudo, because the
init script re-appends `NOPASSWD` on every start. That is the out-of-band route
for a host that has fallen outside the window.

**Keeping one authentication path that does not depend on the secret being
rotated is not a lab shortcut — it is the design.** In this lab it is
`docker restart`. In production it is the console, the hypervisor, or hands.

---

## 3. The become password, end to end

### 3.1 The window that already exists

`ansible/playbook.yml` implements a rotation window, and Phase 4 does not
reinvent it. It was written against a real lockout and it works:

| step | who | what |
|---|---|---|
| 1 | operator | `configure-phase3.sh --rotate` writes version N; N-1 is still readable |
| 2 | PLAY 1 | fetches N-1 with `version: "{{ become_secret.metadata.version \| int - 1 }}"`, `when: version > 1`, `failed_when: false` |
| 3 | PLAY 2 | probes sudo with `raw: /bin/true` + `become: true` + `ignore_errors: true`, using the **current** password |
| 4 | PLAY 2 | if that failed and a previous version exists → `set_fact ansible_become_password` to it, re-probe |
| 5 | PLAY 2 | if neither works → `ansible.builtin.fail` naming the out-of-band recovery |
| 6 | PLAY 2 | `ansible.builtin.user` installs N's hash |
| 7 | PLAY 2 | **switches back to N, then runs `sudo -k`** — without this the rest of the play rides sudo's 15-minute timestamp cache and proves nothing |

Step 3 is only possible because **a wrong sudo password is an Ansible task
failure** (`failed=1, unreachable=0`), not an unreachable host — so
`ignore_errors: true` can catch it and recover.

One honest wrinkle worth knowing before you read the output: when there is **no
readable previous version**, the fallback `set_fact` is skipped, so the task
named *"Does the PREVIOUS password open sudo"* re-probes with the **same**
current password and fails again. The outcome is right — the `fail` task then
prints the out-of-band recovery — but the task name is misleading in that one
case. It costs one extra failed probe. Left alone deliberately: changing a
Phase 3 file that works, to fix a label, is not worth the risk.

Right now `secret/ansible/become` is at **v2 with v1 destroyed**, so the very
next rotation is the first one that will open a window you can actually see.

### 3.2 The walkthrough

```bash
cd ~/vault-iac-lab
source ~/.vault-lab/env.sh
make rotate            # === scripts/rotate-and-verify.sh
```

`scripts/rotate-and-verify.sh` runs, in order:

```text
CHECK 0   preflight        Vault up + unsealed, token accepted, target running,
                           git tree clean, and the target ALREADY in sync with
                           Vault. It refuses to rotate a lab that is already
                           broken, because you cannot then tell "the rotation
                           broke it" from "it was already broken".
CHECK 1   BEFORE           version, hash digest, /etc/shadow digest, previous
                           version state, StartedAt, stamp time.
STEP  2   rotate           ./scripts/configure-phase3.sh --rotate
                           then names the window state out loud.
STEP  3   deliver          source ansible-approle-env.sh && ansible-playbook
                           playbook.yml, in a subshell so the throwaway
                           ssh-agent and the SecretID do not outlive the step.
CHECK 4   AFTER            the same six values again.
CHECK 5   it changed       hash digest differs, and /etc/shadow now equals it.
CHECK 6   zero touch       git status --porcelain is empty; manifest clean.
CHECK 7   no drift         StartedAt is unchanged between BEFORE and AFTER.
CHECK 8   stamp is fresh   configured_at >= StartedAt.
```

To see the plan without changing anything:

```bash
make rotate-plan       # === scripts/rotate-and-verify.sh --dry-run
```

### 3.3 The zero-touch proof

The proof has two halves, and neither prints a secret.

**Half one: the value changed, and the host took it.** Both sides are compared
as `sha256(...)` truncated to 16 hex characters — enough to tell two values
apart, useless for recovering either.

```text
EXPECTED OUTPUT — the digests below are placeholders. Yours will differ.
What matters is which ones MATCH, not what they are.

────────────────────────────────────────────────────────────
  CHECK 1 — BEFORE
────────────────────────────────────────────────────────────
    secret/ansible/become version            2
      password_hash  sha256[0:16]            4b91c0d7e2af3618
    target /etc/shadow  sha256[0:16]         4b91c0d7e2af3618
    previous version destroyed?              true
    target StartedAt                         2026-08-24T03:39:31.481528701Z
    stamp configured_at                      2026-08-24T03:52:11Z
  PASS  snapshot taken. The only two secret-derived values above are sha256
    digests, computed and discarded inside one pipeline. Nothing was printed.

...

────────────────────────────────────────────────────────────
  CHECK 4 — AFTER
────────────────────────────────────────────────────────────
    secret/ansible/become version            3
      password_hash  sha256[0:16]            e07f5a2c9b14d833
    target /etc/shadow  sha256[0:16]         e07f5a2c9b14d833
    previous version destroyed?              false
    target StartedAt                         2026-08-24T03:39:31.481528701Z
    stamp configured_at                      2026-08-24T04:18:57Z

────────────────────────────────────────────────────────────
  CHECK 5 — the new value reached the consumer, and nothing was printed
────────────────────────────────────────────────────────────
  PASS  the stored hash CHANGED   v2 4b91c0d7e2af3618  ->  v3 e07f5a2c9b14d833
  PASS  the target's /etc/shadow now holds the NEW hash, byte for byte
    before: shadow=4b91c0d7e2af3618  vault=4b91c0d7e2af3618
    after : shadow=e07f5a2c9b14d833  vault=e07f5a2c9b14d833
    Vault wrote it, Ansible carried it, and no file in this repo mentions either.
```

Read the four digests as a 2×2: **before, host == Vault. After, host == Vault.
Across, both changed.** A rotation that changed Vault and not the host would
show as two different digests on the AFTER row, and that is exactly the failure
mode this table exists to catch.

**Half two: no file changed.** This is the part that makes it *zero-touch*
rather than merely *automated*:

```text
EXPECTED OUTPUT

────────────────────────────────────────────────────────────
  CHECK 6 — ZERO TOUCH: the rotation changed no file in this repository
────────────────────────────────────────────────────────────
  PASS  git status --porcelain is EMPTY after a full rotation
    no playbook edited, no inventory edited, no variable re-typed. Ansible
    reads the value from Vault at run time, so a new credential flows
    through unchanged code.
  PASS  phase4-manifest.sha256: every shipped file byte-identical to what was delivered
```

**Did the container restart between the two measurements?** This is asked and
answered explicitly, because a before/after comparison that straddles an
unnoticed start is measuring the start:

```text
EXPECTED OUTPUT

────────────────────────────────────────────────────────────
  CHECK 7 — did the target start underneath the measurement?
────────────────────────────────────────────────────────────
    ...
    StartedAt is the field. RestartCount is NOT: a daemon-level restart leaves
    it at 0 while StartedAt moves, so it would report no drift through exactly
    the event that caused the drift.

    before: 2026-08-24T03:39:31.481528701Z
    after : 2026-08-24T03:39:31.481528701Z
  PASS  same start time — the before/after comparison is valid
```

That correction is not theoretical. `RestartCount` counts restarts the Docker
daemon performed on a running container. When Docker Desktop or WSL comes back
and `restart: unless-stopped` brings the container up, the counter stays at
**0** while `StartedAt` moves — which is precisely the event that resets the
deploy password and re-appends `NOPASSWD`.

And CHECK 8 bounds the artefact that Phase 3 uses as proof:

```text
EXPECTED OUTPUT

────────────────────────────────────────────────────────────
  CHECK 8 — the stamp describes THIS container, not a previous one
────────────────────────────────────────────────────────────
    stamp configured_at : 2026-08-24T04:18:57Z
    container StartedAt : 2026-08-24T03:39:31.481528701Z
  PASS  the stamp was written AFTER this container started — it describes the live state
```

`/etc/vault-lab-phase3.stamp` lives in the container layer and survives a
start, so after a restart it goes on asserting a privileged write that is no
longer true. **An artefact proving something happened once is not proof that it
is still true.** Phase 4 does not change the stamp; it bounds it by time.

### 3.4 VERIFICATION BLOCK — the command that MUST FAIL

Phase 3 proved that **Terraform cannot read** the become password. Phase 4
proves the other half, and it is the half that matters *after* a rotation:
**the consumer cannot rewrite its own credential.**

If `ansible-policy` had `create`/`update` on that path, a compromised playbook
run could set a password it chose itself, on every host it reaches, and lock
the operator out. Read is enough to *use* a credential. Write is enough to *own
the host*.

```bash
cd ~/vault-iac-lab
source ~/.vault-lab/env.sh

# mint a real ansible AppRole token — the denial must be measured from the
# denied identity's own point of view, not from the operator's
RID=$(vault read  -field=role_id   auth/approle/role/ansible/role-id)
SID=$(vault write -f -field=secret_id auth/approle/role/ansible/secret-id)
ANS=$(vault write -field=token auth/approle/login role_id="$RID" secret_id="$SID")

# THIS is the command that must fail
VAULT_TOKEN="$ANS" vault kv put secret/ansible/become password=THIS-WRITE-MUST-BE-DENIED
```

```text
EXPECTED OUTPUT — and a zero exit code here is a failed lab, not a passed test

Error writing data to secret/data/ansible/become: Error making API request.

URL: PUT http://127.0.0.1:8200/v1/secret/data/ansible/become
Code: 403. Errors:

* 1 error occurred:
	* permission denied
```

The three lines that are Vault's, and that you should read: **`URL: PUT`**,
**`Code: 403`**, **`permission denied`**. The first line is the CLI's own
wording for a write rather than a read; every denial in Phases 1–3 exited with
code **2**, and `verify-phase4.sh` prints the code it actually observed rather
than asserting one.

`make verify4` runs exactly this as CHECK 3, and it does something the manual
form does not: it asks the policy engine first.

```bash
vault token capabilities secret/data/ansible/become   # must print exactly: read
```

If that answer is anything other than `read`, **the write might succeed** — and
a successful write installs a password nobody holds. So CHECK 3 refuses to run
the destructive form until the non-destructive form agrees. A must-fail test
that damages the lab when it does not fail is a bad test.

If it ever *does* succeed, recover immediately:

```bash
./scripts/configure-phase3.sh --rotate
docker restart vault-lab-ssh-target && sleep 5
source ./scripts/ansible-approle-env.sh && make ansible-run
```

### 3.5 `verify-phase4.sh`, and how 4.2 appends to it

Three checks in 4.1:

| CHECK | What it proves |
|---|---|
| 1 | `secret/ansible/become` has been rotated at least once, the target's `/etc/shadow` holds exactly the hash Vault holds, and the previous version's state is named — readable / destroyed / absent, three states, not two |
| 2 | the proof is **fresh**: `stamp.configured_at >= container StartedAt` |
| 3 | **MUST FAIL** — the ansible AppRole cannot write its own become password |

It is wired into `scripts/verify-all.sh` as **section I**, gated on the same
`runtime_ok` flag as E, F and H: with no working Vault it can prove nothing,
and a skipped proof must never read as a pass.

Check **numbers are assigned at run time** by `check_header`, in the order the
`CHECKS` array lists them. 4.2 and 4.3 add a function above the marker and
append its name to the end of that array:

```bash
# APPEND POINT FOR 4.2 AND 4.3
CHECKS=(
  check_rotation_landed
  check_proof_is_fresh
  check_consumer_cannot_write
)
# END APPEND POINT
```

Nothing renumbers, nothing is rewritten, and **CHECK 3 stays CHECK 3** — which
matters, because this document and the report both cite it by number.

### 3.6 Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `CHECK 0` refuses: *the target's /etc/shadow does NOT match the current secret/ansible/become* | The container has started since the last play. The init script reset the deploy password to a random 8-character value nobody holds. Check `docker inspect -f '{{.State.StartedAt}}' vault-lab-ssh-target` — **not** `RestartCount`, which stays 0 | `source ./scripts/ansible-approle-env.sh && make ansible-run`, then re-run the rotation. This is the compliance run working, not a defect |
| PLAY 2: *Does the CURRENT password open sudo* → **fatal, ignored**, then *Fall back to the PREVIOUS password* → ok | Correct behaviour, mid-rotation. The host had not caught up; the window rescued it | Nothing. The play installs N's hash and switches back. `changed=2` on that run, `skipped` on the next |
| PLAY 2 fails: *accepts neither the current nor the previous version* | This host is **outside the window**. It holds a password Vault no longer remembers, and no automation that depends on that password can reach it | Out of band only: `docker restart vault-lab-ssh-target && sleep 5`, then `source ./scripts/ansible-approle-env.sh && make ansible-run`. In production this is the console or the hypervisor |
| `ansible-playbook` exits 90 from `rotate-and-verify.sh` | Could not mint a SecretID. `secret_id_num_uses=1` — one source, one run | Re-run the script. If it repeats: `vault read auth/approle/role/ansible` and check the role still exists |
| `CHECK 6` fails: working tree dirty | Something wrote into the repo during the rotation, or you had uncommitted work when you started | `git status`. State, plan and log files are gitignored and must never appear. If it is your own edit, commit or stash it and re-run — the zero-touch claim is only meaningful from a clean baseline |
| `CHECK 7` fails: *the container STARTED during this rotation* | Docker Desktop or WSL restarted mid-run | Re-run the play, then re-run `make rotate` before screenshotting. The before/after table currently straddles a factory reset and is measuring the wrong thing |
| `CHECK 8` fails: *the stamp predates this container's current start* | The stamp is stale: it asserts a privileged write that a restart undid | `source ./scripts/ansible-approle-env.sh && make ansible-run` |
| `make rotate` did something different from last week | It did. It no longer runs `configure.sh --rotate`; see §0. The old recipe is `make rotate-keys-vault-only` | Read §0 before using either |
| `CHECK 0` refuses right after the merge: *8 uncommitted change(s)* | The guard is correct and an earlier draft of this checklist was not. `rotate-and-verify.sh` will not rotate a dirty tree, because CHECK 6 proves *"the tree is still clean afterwards"* and that is meaningless without a clean starting point | **Commit first** — step 6 above. `--allow-dirty` exists for a lab you are deliberately experimenting in, and it forfeits CHECK 6 |
| `git commit` fails: *docs/phase4-rotation.md: marked executable but has no (or invalid) shebang* | The file was copied from `/mnt/d/`. DrvFs presents every file as `0777`, so `cp` onto ext4 lands it `0755`, and pre-commit's `check-executables-have-shebangs` correctly rejects an executable Markdown file. The hook is right | `chmod -x docs/phase4-rotation.md` then `git add --chmod=-x docs/phase4-rotation.md`. The content is unchanged, so `sha256sum -c phase4-manifest.sha256` stays clean — a mode is not a hash. `install-phase4-files.sh` now sets the modes itself |

### 3.7 Screenshot this — Week 4, days 1–2

1. `make -n rotate` **before and after** the patch — the one-line diff that
   turns a stranding bug into an ordered command.
2. The `CHECK 1 — BEFORE` and `CHECK 4 — AFTER` blocks side by side. Four
   digests, two of them changed, host equal to Vault on both rows.
3. `CHECK 5` — *the target's /etc/shadow now holds the NEW hash, byte for byte*.
4. `CHECK 6` — *git status --porcelain is EMPTY after a full rotation*. This is
   the zero-touch claim, and it is one line.
5. `CHECK 7` and `CHECK 8` together — same `StartedAt`, and a stamp that
   postdates it.
6. PLAY 2 mid-rotation, if you catch it: the ignored `fatal` on the current
   password followed by the successful fallback. That is the window doing its
   job, and it is the most interesting screenshot in the phase.
7. **The must-fail**: the `Code: 403 ... permission denied` block from §3.4.
8. `make verify-all` ending in *58+ passed / 0 failed / 0 skipped* with section
   **I** present.

### 3.8 Run this in WSL — Phase 4.1 checklist

```bash
# -- 1. Confirm the baseline you are starting from -----------------
cd ~/vault-iac-lab
git status --short                      # must be empty
sha256sum -c phase3-manifest.sha256 | grep -c FAILED    # must print 0

# -- 2. Install the three NEW files --------------------------------
#   It copies exactly three paths, refuses to overwrite anything that
#   already exists with different content, seeds phase4-manifest.sha256
#   from phase3's whole tree, and sets the file modes explicitly.
bash /mnt/d/"Trusted Secrets Pipeline"/phase4/install-phase4-files.sh

# -- 3. Apply the patch scripts, in this order ---------------------
#   Each touches ONE file, checks its anchors, refuses to guess, re-runs
#   the relevant validation and amends phase4-manifest.sha256. All are
#   safe to run twice.
cd ~/vault-iac-lab
bash /mnt/d/"Trusted Secrets Pipeline"/phase4/patch-phase4-common-lib.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4/patch-phase4-makefile.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4/patch-phase4-verify-all.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4/patch-phase4-threat-model.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4/fix-phase41-reva.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4/fix-phase41-revb.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4/fix-phase41-revc.sh

# -- 4. Look at what changed BEFORE you trust any of it ------------
git status --short
#   expect exactly 4 new files and 4 modified:
#     ??  docs/phase4-rotation.md
#     ??  phase4-manifest.sha256
#     ??  scripts/rotate-and-verify.sh
#     ??  scripts/verify-phase4.sh
#     M   Makefile
#     M   docs/threat-model.md
#     M   scripts/lib/common.sh
#     M   scripts/verify-all.sh
#   If any OTHER file is modified, stop.

git diff -- Makefile                    # read this one in full. It changes `rotate`.

# -- 5. File-level checks. No Docker, no Vault needed --------------
make verify-static

# -- 6. COMMIT NOW. Before any rotation. ---------------------------
#   This is not tidiness. CHECK 0 of rotate-and-verify.sh REFUSES to run
#   on a dirty tree, deliberately: CHECK 6's entire claim is
#   "git status --porcelain is EMPTY after the rotation", and that
#   sentence proves nothing unless it was empty BEFORE.
#
#   chmod -x first: the doc arrives from /mnt/d, where DrvFs reports every
#   file as 0777, so `cp` lands it 0755 on ext4 and pre-commit's
#   check-executables-have-shebangs rejects a Markdown file with no shebang.
chmod -x docs/phase4-rotation.md
git add -A
git add --chmod=-x docs/phase4-rotation.md
make scan
git commit -m "Phase 4.1 - rotate the become password, ordered and proven"
git status --short                      # must be empty again

# -- 7. See what a rotation would do, without doing it -------------
source ~/.vault-lab/env.sh
make rotate-plan

# -- 8. Rotate -----------------------------------------------------
make rotate

# -- 9. Verify Phase 4 on its own ----------------------------------
make verify4

# -- 10. The must-fail, by hand. It is SUPPOSED to fail ------------
RID=$(vault read  -field=role_id   auth/approle/role/ansible/role-id)
SID=$(vault write -f -field=secret_id auth/approle/role/ansible/secret-id)
ANS=$(vault write -field=token auth/approle/login role_id="$RID" secret_id="$SID")
VAULT_TOKEN="$ANS" vault kv put secret/ansible/become password=THIS-WRITE-MUST-BE-DENIED
#   expect: Code: 403 ... permission denied

# -- 11. THE GATE. This is the only status that counts -------------
make verify-all
#   expect sections A-I, and 0 failed.

# -- 12. Tag it. The tree is STILL clean, and that IS the deliverable
git status --short                      # still empty. The rotation edited nothing.
git tag phase4.1-verified
```

**Then stop.** 4.2 is the SSH keypair and closing the window; 4.3 is the
operator identity, incident response and the README. 4.2 builds on the output
of step 10.

### 3.9 What was actually validated

Checked before the first run, without Docker or Vault:

| Check | Result |
|---|---|
| `bash -n` on both new scripts and all four patch scripts | clean |
| `shellcheck -x -s bash` on both new scripts, against the real `scripts/lib/common.sh` | clean |
| Patches applied to a reconstruction of the tree — the Phase 3 tarball plus all six `fix-phase3-rev2*.sh` scripts — then re-applied | idempotent; every anchor matched exactly once |
| `make -n help`, `make -n rotate`, `make -n rotate-plan`, `make -n rotate-keys-vault-only`, `make -n verify4` | all parse and resolve |
| Every Makefile recipe line begins with a real tab | verified byte-wise |
| `./scripts/verify-all.sh --help` after patching | runs |
| `docs/threat-model.md` table structure | rows 1–35, no duplicates, every row exactly 5 columns |
| `detect-private-key` blacklist literals in anything added | none |
| `digest16` against `sha256sum` on a known input | agrees |

Not validated, because it needs the running lab: everything in an
`EXPECTED OUTPUT` block, and the exact first line of the 403 in §3.4.

---

## Continued in 4.2

Not in this document, and deliberately not stubbed:

- **The SSH keypair.** `scripts/rotate-and-verify.sh --keys` refuses out loud
  and prints the six-step sequence it will implement. Read it:
  `sed -n "/EXTENSION POINT/,/^      warn /p" scripts/rotate-and-verify.sh`
- **Closing the window.** Nothing here destroys version N-1, so the window this
  phase opens stays open. 4.2 adds the destroy step, the check that proves
  every consumer is on N first, and a demonstration that a host left outside
  the window cannot be rescued by automation.
- **`secret/db/creds`**, which rides along with the keypair — see §1.3.

And in 4.3: the operator identity that replaces the root token, incident
response with the audit-log queries, and the README rewrite.
