# Phase 4: Zero-Touch Credential Rotation

> **Scope: Phases 4.1 and 4.2.** Sections 0-3 are **4.1** - the rotation model,
> the order, and the become password. Sections 4-7 are **4.2** - the SSH
> keypair, closing the rotation window, and the provider deprecation. The
> operator identity, incident response and the README rewrite are **4.3**, and
> they append to this file by patch. See
> Sections 8-10 close the project: the operator identity, incident
> response, and [Closing](#closing). There is no 4.4.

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
that path, and Vault mints a brand-new PostgreSQL role with a 1-hour lease.
Closing the ephemeral resource does **not** revoke that lease: the first real
runs showed one login left behind per walk. It stays valid until
`make tf-clean-leases` revokes it or the hour runs out, so clean up after every
plan and apply. Two `make tf-plan` runs a minute apart produce two different
usernames and two different passwords, and no one ever has to rotate either.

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

And the full sequence. Since 4.2 every step of it exists:
`make rotate-keys` is 3-7 plus the run at 9, `make rotate` is 8-9,
and closing the window at 10 is `make close-window`.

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

> **This is the checklist of the first installation, in August 2026.** It
> copies files from the laptop's D: drive. They are not in this repository and
> nobody needs them: what they installed is already here. To build the lab, use
> the README or `./tools/lab.sh week4.1`.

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

## 4. The SSH keypair, end to end

> Sections 4-7 are **Phase 4.2**. They were written against a lab that was
> green before they started: `make verify-all` at **59 passed / 0 failed /
> 0 skipped**, sections A-I, working tree clean, tag `phase4.1-verified`,
> `secret/ansible/become` at v3 with v2 still readable. As in 4.1, **the output
> blocks were written before the first run** - each of them is labelled
> `EXPECTED OUTPUT`, and [§7.5](#75-what-was-actually-validated-in-42) lists
> what was checked and what was then measured.

Section 3 rotated a password. This rotates the credential that gets you to the
host *before* a password is ever asked for, and that changes the problem
completely: the become password has a window, and the key has none.

> **PLAY 1 fetches version N and N-1 of the become password and PLAY 2 falls
> back. Nothing in this repo does that for the key** — Ansible authenticates
> with the key before `sudo` exists as a concept, so a host that has not taken
> the new public key is *unreachable*, not merely un-`sudo`-able.

### 4.1 The container must be replaced. That is not a choice.

Follow the value:

```text
secret/ssh/deploy-pub
  -> data.vault_kv_secret_v2.deploy_pub          terraform/main.tf line 58
  -> local.deploy_public_key                     line 67  (trimspace)
  -> "PUBLIC_KEY=${local.deploy_public_key}"     line 156, an ELEMENT of
  -> docker_container.ssh_target.env
```

`env` on `kreuzwerker/docker`'s `docker_container` is `ForceNew`. A container's
environment is fixed at creation by Docker itself, so the provider has no
in-place path to offer and does not pretend to.

**It cannot be done without replacing the container.** Not "we chose not to" —
there is no argument to set, no `lifecycle` block that helps, and
`ignore_changes` would only make Terraform stop noticing that the host is on the
wrong key. The plan says so itself, and the attribute it names is **`env`**:

```bash
make tf-plan
```

```text
MEASURED ON HARDWARE, 2026-08-25 - trimmed to the lines that carry the answer

Terraform used the selected providers to generate the following execution plan.
Resource actions are indicated with the following symbols:
-/+ destroy and then create replacement

Terraform will perform the following actions:

  # docker_container.ssh_target must be replaced
-/+ resource "docker_container" "ssh_target" {
      ~ env                = (sensitive value) # forces replacement
      ~ id                 = "cb290cd72b67..." -> (known after apply)
        name               = "vault-lab-ssh-target"
        # (22 unchanged attributes hidden)
    }

Plan: 1 to add, 0 to change, 1 to destroy.
```

**`(sensitive value)`, not a diff.** `kreuzwerker/docker` marks the whole `env`
attribute Sensitive - because people put secrets in container environments, which
is the same reason Phase 2 kept `USER_PASSWORD` out of it. So the plan tells you
`env` forced the replacement and refuses to tell you what changed inside it. That
is the provider being right, and it is why reading the plan **as data** is the
tool and not a nicety: the prose cannot answer "which element", and neither can
you by eye.

The exact rendering moves between Terraform versions, so `rotate-and-verify.sh`
does not grep that text. It reads the plan **as data**, which is also the form
you should quote in a report:

```bash
terraform -chdir=terraform show -json tfplan \
  | jq '.resource_changes[] | select(.address=="docker_container.ssh_target")
        | {actions: .change.actions, replace_paths: .change.replace_paths}'
```

```text
EXPECTED OUTPUT
{
  "actions": [
    "delete",
    "create"
  ],
  "replace_paths": [
    [
      "env"
    ]
  ]
}
```

`replace_paths` is the machine-readable form of `# forces replacement`. If your
build does not emit it the script says so and falls back to telling you to read
the human plan — it does not quietly report "no replacement", because that is
the one wrong answer that would skip the `ssh-keygen -R` step.

**Is the replacement acceptable?** Here, yes, and for a reason worth stating
plainly rather than as a consolation: the replacement is not damage the
rotation causes, it is the *delivery mechanism*. The container comes back with
the new key already installed, and it comes back factory-fresh, which means a
single Ansible run puts everything else back in one pass. Compare that with the
alternative — editing `authorized_keys` in place on a live host — where you
must add the new key, prove every client has switched, and only then remove the
old one, which is a two-change sequence with a soak between them and no way to
test it in a lab that has one host.

The honest gap is in `docs/threat-model.md`, in the accepted weaknesses:
**this lab never demonstrates the pet-server case, because it never has to.**
Immutable infrastructure makes key rotation easy by making it not a rotation.

### 4.2 The runbook

Every command, in order. `make rotate-keys` runs exactly this sequence and
checks each step; this table is what it is doing and why you cannot reorder it.

| # | Command | What it proves | What breaks if you skip it |
|---|---|---|---|
| 0 | `git status --porcelain` must be empty, and `make tf-init` must already have run | The zero-touch claim has a baseline, and `terraform/.terraform` exists | CHECK 0 refuses a dirty tree on purpose. And a missing `.terraform` fails at step 3 — *after* step 1 has already put a new key in Vault, which strands the lab in the exact state this script exists to avoid |
| 1 | `./scripts/configure.sh --rotate` | A new `secret/ssh/deploy` **and** a new `secret/db/creds`. One call, both paths, no flag to separate them | Nothing rotates |
| 2 | `./scripts/configure-phase2.sh` | `secret/ssh/deploy-pub` is rewritten from the new private key, so the two paths agree again | Vault holds a private key from version N and a public key from N-1, **and nothing says so**. Terraform then pushes the *old* public key and Ansible logs in with the *new* private key. `playbook.yml` PLAY 1's assert catches it — after the container has already been replaced with the wrong key |
| 3 | `make tf-plan` then `make tf-apply` | The new public key reaches the host. **This REPLACES the container** — `env` is `ForceNew` | Ansible cannot log in at all. Not "sudo fails" — SSH AUTH fails, before sudo is reached, and the rotation window covers the password, not the key |
| 4 | `make tf-clean-leases` | Every dynamic PostgreSQL login those walks minted is revoked | Plan and apply are **two** Terraform walks and the ephemeral resource opens a fresh 1h login on each. Terraform's close does not revoke the lease — `docs/threat-model.md` row 19 — so two orphaned database logins survive every rotation, forever, once per rotation |
| 5 | `ssh-keygen -R '[127.0.0.1]:2222' -f ~/.vault-lab/known_hosts` | The stale host key is gone, so `accept-new` can TOFU the new one | The replacement generated **new SSH host keys**. `StrictHostKeyChecking=accept-new` trusts an unknown key once and correctly **REFUSES a changed one**, so the play dies with `REMOTE HOST IDENTIFICATION HAS CHANGED`. That refusal is ssh being right |
| 6 | `source ./scripts/ansible-approle-env.sh && make ansible-run` | One run reinstalls `python3`, sets the become password from Vault, re-hardens `/etc/sudoers` and rewrites the stamp — and it gets in with the **new** private key, which is the proof the push landed | The host sits with passwordless sudo, no python3, no stamp and a random password nobody holds. `verify-phase4.sh` CHECK 1 and CHECK 2 both fail, correctly |

**Step 5 is conditional and the script keeps it conditional.** It resets
`known_hosts` only when it *observed* a replacement, by comparing the container
ID before and after — identity, not a timestamp. Removing a `known_hosts` entry
you did not have to remove turns `accept-new` into trust-anything for one
connection; it is not a tidy-up step.

`ssh-keygen -R` leaves the previous file as `~/.vault-lab/known_hosts.old`.
Those are host *public* keys, so nothing is exposed, but delete it when you are
done: a stale `.old` is how you end up debugging a key no host has offered for
a week.

### 4.3 What the replacement destroys, and what puts it back

| Destroyed by the replacement | Why | What restores it |
|---|---|---|
| `/config` and everything in it | New container, new writable layer | The image's init script, on first start |
| The installed `python3` | Alpine ships none; Phase 3 `apk add`s it into the container layer | PLAY 2 task 2, `ansible.builtin.raw`, which needs no interpreter |
| The hardened `/etc/sudoers` | The init script re-appends `deploy ALL=(ALL) NOPASSWD: ALL` on **every** start | PLAY 2 task 5, `ansible.builtin.replace` with `visudo -cf` validation |
| The deploy account's password | `USER_PASSWORD` is deliberately unset by Terraform, so the init script generates a random 8-character value nobody holds | PLAY 2 task 4, from `secret/ansible/become.password_hash` |
| `/etc/vault-lab-phase3.stamp` | It lives in `/etc`, in the container layer | PLAY 2 task 7 |
| The SSH **host** keys | Generated per container | Nothing restores them — they are *supposed* to be new. `ssh-keygen -R` is what accepts that |

Every one of those is repaired by the single run in step 6. That is the payoff
for doing the keys first: one Ansible run at the end delivers the new key
authentication **and** the become password, and neither of them is in a file.

### 4.4 What happens to CHECK 2 across a replacement

CHECK 2 bounds the Phase 3 stamp by time: `stamp.configured_at >= container
StartedAt`. A replacement makes **both** of those new, so it is worth being
precise about what the check does and does not survive.

| Moment | `StartedAt` | stamp | CHECK 2 |
|---|---|---|---|
| Before the rotation | old | old, but newer than `StartedAt` | **PASS** |
| Between `make tf-apply` and the Ansible run | **new** | **absent** — new container, no stamp | **FAIL**: *"has no configured_at — PLAY 2 has never completed on this container"* |
| After the Ansible run | new | new, and newer than `StartedAt` | **PASS** |

That middle row is not a defect and should not be smoothed over: for those few
minutes the host genuinely has no proof that a privileged write ever happened
on it, because none has. CHECK 1 fails in the same window for the same reason —
`/etc/shadow` holds the init script's random value, not Vault's hash.

The subtle point: after a replacement CHECK 2 is *weaker* than it looks. Both
timestamps are minutes old, so the check confirms only what it ever confirmed —
that the play ran **after this start**. It never claimed the stamp was recent
in absolute terms, and a replacement is the moment that distinction is easiest
to misread.

### 4.5 `secret/db/creds` rides along, and you do not get a vote

`configure.sh --rotate` writes `secret/db/creds` and `secret/ssh/deploy` in one
call. There is no flag to do only one:

```bash
sed -n '/^step_secrets()/,/^}/p' scripts/configure.sh
```

Nothing breaks. `app_rw` is not a PostgreSQL role, nothing authenticates with
it, and `terraform/main.tf` uses `database/creds/terraform`, which is dynamic.
Its only consumer is `terraform/insecure-demo`, the deliberate leak.

But there is a consequence, and `rotate-and-verify.sh --keys` **fails** on it
rather than mentioning it in passing:

> If `terraform/insecure-demo/terraform.tfstate` exists, it now holds a
> **retired** password in cleartext. Rotating the secret in Vault did not reach
> into that file and never will.

A retired credential in a state file is in one way worse than a current one:
nothing will ever rotate it again, and nobody is watching a value they believe
was replaced. `docs/threat-model.md` row 38. The fix is one command:

```bash
make tf-insecure-clean
```

### 4.6 What `make rotate-keys` adds over running the six commands by hand

Nothing about the *sequence* — it is the same six steps. What it adds is
measurement you would not do by hand at three in the morning:

- **CHECK 0** refuses to start if the keypair has already drifted, if
  `terraform/` is not initialised, if the container is not running, or if the
  tree is dirty. It fails *before* anything is written to Vault.
- It reads the plan as JSON and names the attribute forcing the replacement.
- It detects the replacement by **container ID**, and resets `known_hosts` only
  if it saw one.
- It waits for `sshd` on `127.0.0.1:2222` to answer before running the play,
  instead of guessing at a `sleep`.
- It proves afterwards that the fingerprint in Vault, the fingerprint in
  `docker inspect`, and the fingerprint in the stamp are the same string.
- It proves the become password was **not** rotated and that the host is back
  on it — the keys-first-become-second ordering, checked rather than asserted.

`make rotate-keys-plan` prints the plan and the BEFORE table and changes
nothing. Run that first, every time.

---

## 5. Closing the rotation window

Section 3 opened a window and never closed it. That is fine for one rotation
and wrong as a steady state: nothing destroys version N-1, so every become
password this lab has ever set stays readable at its own version number, to
exactly the identity that is supposed to hold only the current one.

```bash
vault kv get -version=2 secret/ansible/become     # still works. That is the problem.
```

`docs/threat-model.md` row 31. Rotation without a bound is **accumulation, not
replacement.**

### 5.1 The step

```bash
vault kv destroy -versions=2 secret/ansible/become
```

One command. `destroy` removes the ciphertext for that version; `vault kv
undelete` cannot bring it back — that only works on a soft `vault kv delete`.
This is irreversible, which is why the whole of §5.2 comes first.

> **In this lab, v2 was destroyed by hand on 2026-08-25, before the measurement
> in §5.2 existed.** It happened to be safe — the next play's PLAY 2 probe with
> the *current* password returned `ok` on the first try, with the three window
> tasks `skipped`, which is the after-the-fact proof that the host was already
> on v3. But "it happened to be safe" is a description of luck, and the whole of
> §5.2 is the difference between that sentence and a measurement. `make
> close-window` now correctly reports *v2 is already destroyed — nothing to do*;
> to exercise the measurement, rotate the become password once more and close
> the window it opens.

**The consumer cannot do this to itself.** `ansible-policy` has no capability
on `secret/destroy/ansible/become`, and `verify-phase4.sh` prints that in its
capabilities block:

```text
    ans -> secret/data/ansible/become         : read
    ans -> secret/metadata/ansible/become     : read
    ans -> secret/destroy/ansible/become      : deny
```

Read on the data path so it can *use* the credential. Read on the metadata path
so it can *see* that a rotation happened without being handed one. Deny on
destroy, because closing a window is an operator decision about a fleet, not a
consumer decision about itself.

### 5.2 The measurement that must come first

The question is not "did the last run succeed". It is **"is every consumer, right
now, holding version N?"** — and the difference between those two sentences is a
stranded host.

`make close-window` measures and destroys nothing:

```bash
make close-window
```

```text
EXPECTED OUTPUT

  STEP 2 - MEASURE every consumer. Not ask. Not assume.
────────────────────────────────────────────────────────────
    vault password_hash sha256[0:16] : db6284c145f1781e

    CONSUMER                     shadow sha256[0:16] VERDICT
    ---------------------------- ------------------ -------
    vault-lab-ssh-target         db6284c145f1781e   on N

    1 consumer(s): 1 on N, 0 behind, 0 uninspectable

  PASS  every consumer is proven to be on v3 - the window can be closed

  STEP 3 - destroy v2
────────────────────────────────────────────────────────────
[!] NOT destroying anything: --yes was not given.

    vault kv destroy -versions=2 secret/ansible/become
```

Three things about that table are deliberate:

1. **The consumer list comes from the inventory**, not from a constant:
   `ansible-inventory -i ansible/inventory/inventory.ini --list | jq '.ssh_targets'`.
   A host that is a consumer but is not in the inventory is invisible to this
   measurement, and that is a property of your inventory, not of Vault.
2. **The comparison is of digests, never of values.** `sha256(...)[0:16]` of
   Vault's `password_hash` against `sha256(...)[0:16]` of the host's
   `/etc/shadow` field. Equal means the host holds exactly what Vault holds.
   Neither value is printed, so the table is safe to screenshot.
3. **An empty consumer list is UNKNOWN, not "no consumers".** If
   `ansible-inventory` cannot be run, the script refuses rather than concluding
   that there is nobody to strand.

Then, and only then:

```bash
make close-window-yes
```

Two targets rather than a confirmation prompt, because the irreversible half
should be something you had to type.

### 5.3 A consumer you cannot inspect

This is the case that matters in production and it has an honest answer:
**you do not destroy on its behalf.**

"The last run said `ok`" is a memory of a measurement, not a measurement. A host
that was on N an hour ago may have been restored from a snapshot, rebuilt from a
stale image, or — in this lab exactly — restarted, which resets its password to
a random value. `make close-window` counts such a host as `UNINSPECTABLE` and
refuses. In order of preference:

1. **Make it inspectable.** Measure its live state the way the table above
   measures the one host this lab can reach. This is the only option that
   actually answers the question.
2. **Require an attestation only the new credential could have produced.**
   `/etc/vault-lab-phase3.stamp` is that shape: it is written as root by a task
   that only succeeds if the become password worked, and CHECK 2 bounds it by
   `StartedAt` so it cannot vouch for a state a restart has since undone. An
   artefact proving something happened *once* is not proof that it is still
   true — that is the same lesson CHECK 2 exists for.
3. **If neither is possible, do not destroy.** Soft-delete instead:

   ```bash
   vault kv delete -versions=2 secret/ansible/become     # reversible
   vault kv undelete -versions=2 secret/ansible/become   # if something screams
   ```

   Wait one full change window with the version soft-deleted. If nothing
   complains, destroy. If something does, you have just discovered a consumer
   you did not know about, non-destructively.

   Vault can also bound the history on a timer rather than on your memory, with
   `delete_version_after` in the path's metadata. **Check the exact flag on your
   build before writing a runbook around it** — `vault kv metadata put -h` — and
   note that it soft-deletes, so it bounds *readability*, not the ciphertext.

### 5.4 The stranded host — an INTENDED OUTCOME

A window is only worth building if you can show what the other side of it looks
like. `scripts/strand-demo.sh` manufactures that host, and **the failure it
produces is a deliverable, not a defect.**

```bash
make strand-status      # measure. Changes nothing.
make strand-demo        # BREAKS THE LAB, on purpose, reversibly
```

It overwrites the deploy account's password *inside* the container with a random
value generated by the container's own shell and never returned — so the value
is neither N nor N-1, and this machine never saw it. It is not in `argv`
(threat-model row 4), not in the environment (row 5), not in `~/.bash_history`
(row 3). **Nobody holds it**, which is the entire point.

It refuses to run if `sudo` on the target is still passwordless: a stranded host
that never gets asked for a password is not stranded, and the play would walk
straight through and prove nothing.

Then run the play. It **must** fail:

```bash
source ./scripts/ansible-approle-env.sh && make ansible-run
```

```text
MEASURED ON HARDWARE, 2026-08-25 - the window was CLOSED (v3 destroyed), so
there was no fallback to fall back to. This failure is the deliverable.

TASK [Does the CURRENT password open sudo on this host] ************************
[ERROR]: Task failed: Incorrect sudo password
Origin: /home/saif/vault-iac-lab/ansible/playbook.yml:251:7
249     # wrong sudo password is a TASK failure, not an unreachable host, so it
250     # can be caught and recovered from.
251     - name: Does the CURRENT password open sudo on this host
          ^ column 7
fatal: [vault-lab-ssh-target]: FAILED! => {"changed": false, "msg": "Task failed: Incorrect sudo password"}
...ignoring

TASK [Does the PREVIOUS password open sudo] ************************************
[ERROR]: Task failed: Incorrect sudo password
fatal: [vault-lab-ssh-target]: FAILED! => {"changed": false, "msg": "Task failed: Incorrect sudo password"}
...ignoring

TASK [Neither password opens sudo - say exactly how to recover] ****************
fatal: [vault-lab-ssh-target]: FAILED! => {"changed": false, "msg": "sudo on
vault-lab-ssh-target accepts neither the current nor the previous version of
secret/ansible/become. This host is outside the rotation window: it holds a
password Vault no longer remembers. Recover out of band, which is what console
access exists for - \"docker restart vault-lab-ssh-target\" re-opens
passwordless sudo because the image re-appends NOPASSWD on every start. Then
re-run \"source ./scripts/ansible-approle-env.sh && make ansible-run\" and this
play will install the current password and re-harden sudoers."}

PLAY RECAP *********************************************************************
vault-lab-ssh-target       : ok=3  changed=0  unreachable=0  failed=1  skipped=1  ignored=2
```

Three things in that block are worth knowing before you go looking for them.

**`Fall back to the PREVIOUS password` does not appear at all.** Not as
`skipping`, not as anything: `ansible/ansible.cfg` sets
`display_skipped_hosts = false`, so a skipped task is invisible. It was skipped
because `phase3_prev_password` is empty - PLAY 1's fetch of version N-1 hit a
destroyed version, `failed_when: false` swallowed it, and
`| default('')` did the rest. The task after it then probes a second time with
the *same* current password and fails identically, which is why there are two
`...ignoring` lines and only one fallback that never ran.

**The `Origin:` block is ansible-core 2.21.** It names the playbook line and
prints the source around it, which makes this a better screenshot than the bare
`fatal:` line older versions gave you.

**`ok=3 ... failed=1 skipped=1 ignored=2`.** Ansible prints that `msg` as one
unbroken line; it is wrapped above to fit the page. The counts depend on how far
PLAY 1 got - **the line that matters is `failed=1`.**

Run the demo *before* closing the window instead and the fallback task does run,
reports `ok`, and the next probe still fails: two ignored errors either way, same
conclusion. `failed_when: false` on PLAY 1's fetch is what makes a destroyed N-1
a non-event rather than a crash, so PLAY 2 can say what to do instead of
dying with a bare `Incorrect sudo password`.\n
**No automation in this lab can rescue that host.** Every path Ansible has to it
is gated on a secret the host no longer accepts. That is not a gap in the
design; it is the design being honest about what a rotation can and cannot
reach.

### 5.5 Break-glass, and why the script stops halfway

```bash
make strand-recover
```

That runs `docker restart vault-lab-ssh-target` and **stops**. It does not run
the play for you, and that is deliberate: break-glass and "automation resumes"
are two different kinds of thing, and collapsing them into one command hides
the lesson.

```text
EXPECTED OUTPUT

  BREAK-GLASS - the path that does not depend on the rotated secret
────────────────────────────────────────────────────────────
    StartedAt before : 2026-08-24T03:39:31.481528701Z
    $ docker restart vault-lab-ssh-target
    StartedAt after  : 2026-08-24T18:02:07.914330112Z
  PASS  the container started again - StartedAt moved
    NOPASSWD rules for deploy : 1
  PASS  passwordless sudo is back - the host is reachable again

  RECOVERED HALFWAY. FINISH IT:

      source ./scripts/ansible-approle-env.sh && make ansible-run
```

> **Keeping one authentication path that does not depend on the secret being
> rotated is not a lab shortcut — it is the design.** In this lab it is
> `docker restart`, because the image re-appends `NOPASSWD` on every start. In
> production it is the console, the hypervisor, the BMC, or hands.

The restart also moves `StartedAt`, so `verify-phase4.sh` CHECK 2 reports the
stamp as **STALE** until the play runs again. Correct: everything that stamp
asserts was undone by the restart.

---

## 6. The provider deprecation

`make tf-insecure` on Terraform 1.15.8 with `hashicorp/vault ~> 5.9` prints:

```text
Warning: Deprecated Resource

  with data.vault_kv_secret_v2.db,
  on main.tf line 68, in data "vault_kv_secret_v2" "db":
  68: data "vault_kv_secret_v2" "db" {

Deprecated. Please use new Ephemeral KVV2 Secret resource
```

### 6.1 Where it actually fires — measured, not predicted

This was written expecting the warning in `insecure-demo` only, and saying so
would have been wrong. It fires in the **real** module too:

```bash
make tf-plan 2>&1 | grep -A4 'Deprecated Resource'
```

```text
MEASURED ON HARDWARE, 2026-08-25 — run by the operator

│ Warning: Deprecated Resource
│
│   with data.vault_kv_secret_v2.deploy_pub,
│   on main.tf line 58, in data "vault_kv_secret_v2" "deploy_pub":
│   58: data "vault_kv_secret_v2" "deploy_pub" {
```

It is also **three** warnings, not one. The real `make tf-plan` inside the
rotation printed the data source, then the local that consumes it, then a third:

```text
MEASURED ON HARDWARE, 2026-08-25

│ Warning: Deprecated value used
│
│   on main.tf line 67, in locals:
│   67:   deploy_public_key = trimspace(data.vault_kv_secret_v2.deploy_pub.data["public_key"])
│
│   The deprecation originates from data.vault_kv_secret_v2.deploy_pub
│
│ Deprecated. Please use new Ephemeral KVV2 Secret resource `vault_kv_secret_v2` instead
│
│ (and one more similar warning elsewhere)
```

Terraform is tracing exactly the chain §6.3 describes - data source, then local,
then the consumer - and naming the ephemeral type in the message. The warning
count is the length of the dependency chain, which is a cheap way to see how far
a deprecation reaches before you go looking.

So **both** KV v2 data sources in this repo are deprecated: the one in
`insecure-demo` that must keep persisting to state, and the one in
`terraform/main.tf` that *cannot* be made ephemeral. §6.2 and §6.3 are both
current, not hypothetical. Re-run that `grep` on every provider upgrade — the
day it prints nothing is the day it stopped being a warning and started being an
error.

The ephemeral form the message points at is a resource type on the same
provider. The schema does expose one:

```bash
terraform -chdir=terraform providers schema -json \
  | jq -r '.provider_schemas["registry.terraform.io/hashicorp/vault"] | keys[]'
```

```text
MEASURED ON HARDWARE, 2026-08-25

data_source_schemas
ephemeral_resource_schemas
provider
resource_schemas
```

`ephemeral_resource_schemas` exists on `hashicorp/vault ~> 5.9`, so the
replacement is real rather than aspirational. Get the type names from it rather
than guessing them out of a warning string:

```bash
terraform -chdir=terraform providers schema -json \
  | jq -r '.provider_schemas["registry.terraform.io/hashicorp/vault"].ephemeral_resource_schemas | keys[]'
```

```text
MEASURED ON HARDWARE, 2026-08-25 - 24 ephemeral types. The three that matter
to this repo:

vault_database_secret        <- terraform/main.tf ALREADY uses this one
vault_generic_secret
vault_kv_secret_v2           <- the type the deprecation is pointing at
```

So `ephemeral "vault_kv_secret_v2"` is real on this provider build, and the
deprecation is pointing somewhere that exists rather than at a plan.

**It does not change §6.3.** An ephemeral value still may not be referenced from
`docker_container.env`, so `terraform/main.tf` still cannot migrate. The type
existing and the type being *usable here* are different questions, and only the
second one was ever the blocker.

What it does change is §6.4: the migration for `insecure-demo` now has a name,
and the name is the problem. Note that **`vault_generic_secret` is on that list
too.** If the provider is moving KV reads to ephemeral wholesale, then the
control group's requirement - *a read that PERSISTS to state* - may eventually
have no provider-native answer at all. Check what is still on the data-source
side before assuming a fallback exists:

```bash
terraform -chdir=terraform providers schema -json \
  | jq -r '.provider_schemas["registry.terraform.io/hashicorp/vault"].data_source_schemas | keys[]' \
  | grep -E 'kv|generic'
```

That would be the provider **removing the ability to make this mistake**, which
is a better ending than the one this lab demonstrates. If it happens, say so in
the report rather than quietly rebuilding the control group around something
else: "the tool changed so that the wrong thing is no longer expressible" is a
more interesting finding than "here is how to keep doing the wrong thing".

### 6.2 `terraform/insecure-demo`: switching would destroy the control group

```hcl
data "vault_kv_secret_v2" "db" {
  mount = "secret"
  name  = "db/creds"
}
```

That data source **is the entire point of the module.** It exists so that
`terraform apply` writes a Vault secret into `terraform.tfstate` in cleartext,
and so `make tf-state` can show the contrast with the real module. An ephemeral
resource is *structurally unable* to persist — which means switching it would
produce a state file with nothing in it and silently delete the deliverable.

This is not "we chose to leave it". It is: **the deprecation warning is telling
us to stop doing the thing this module exists to demonstrate.** The warning is
correct advice and the module is correctly ignoring it, and the reason belongs
in a comment in the file rather than in a linter suppression.

### 6.3 `terraform/main.tf`: it *cannot* change. The type system says so.

Before writing "we decided not to", check whether it is even possible. It is
not, and the reason is mechanical rather than a matter of taste.

An ephemeral value may only be referenced in:

- provider configuration blocks
- `provisioner` and `connection` blocks
- write-only arguments
- other ephemeral constructs (ephemeral resources, `ephemeral` variables and
  outputs, and locals used only in the places above)

`local.deploy_public_key` feeds:

```hcl
env = [
  ...
  "PUBLIC_KEY=${local.deploy_public_key}",
]
```

`docker_container.env` is **none of those four.** It is an ordinary persisted
attribute — that is precisely why `docs/threat-model.md` records it as visible
in `docker inspect` and in `terraform.tfstate`, and precisely why `USER_PASSWORD`
was kept out of it in Phase 2. `kreuzwerker/docker` offers no write-only
counterpart for `env`.

So the honest answer for this module is **"it cannot change"**, not "we decided
not to". And the consolation is real rather than rhetorical: the value being
persisted is a **public key**. The Phase 2 design already arranged for the one
Vault value Terraform reads through a data source to be the half of the keypair
that is published to the world by design.

> Least privilege is not only about what gets denied. It is about arranging the
> system so that the leak you cannot prevent is a leak that does not matter.

### 6.4 When the provider actually removes the data source

Deprecated today, removed in some future major version. `versions.tf` pins
`5.11.0`, so nothing breaks on its own. Moving that pin past the next major is
what would break it, and it would break at `init`/`validate`, not silently at
apply.

| Module | What breaks | The migration |
|---|---|---|
| `terraform/main.tf` | `data.vault_kv_secret_v2.deploy_pub` stops resolving; every plan fails | The public key must reach `docker_container.env` some other way, because ephemeral values cannot go there. Options, in order of how much they change the design: **(a)** read it outside Terraform and pass it in as an ordinary `var` — `vault kv get -field=public_key secret/ssh/deploy-pub` in the Makefile, feeding `-var`; **(b)** move key installation out of `docker_container.env` entirely and let Ansible manage `authorized_keys`, which costs the single-source-of-truth property Phase 2 built and gains the ability to rotate without replacing the host; **(c)** stop distributing keys and use Vault's SSH secrets engine. **(a)** is the smallest change and keeps the current design; **(c)** is what production should do |
| `terraform/insecure-demo` | The same failure, in the module whose job is to leak | It must keep leaking, so it needs *a* data source that persists to state. If `vault_kv_secret_v2` is gone, use whatever KV v2 data source replaces it, or fall back to `vault_generic_secret`. If the provider ever offers no persisting read at all, the control group has to be rebuilt around a different provider — at which point the lesson has changed from "data sources persist" to "this provider no longer lets you make this mistake", which is worth writing down rather than papering over |

Neither migration is urgent and neither should be done pre-emptively. What
should be done now is the one-line note in each file saying *why* the warning
is being left alone, so that the next person does not have to re-derive it.

---

## 7. Phase 4.2 — verification, troubleshooting and the checklist

### 7.1 VERIFICATION BLOCK — the command that MUST FAIL

4.1's must-fail proved that the **consumer cannot rewrite its own credential**.
4.2's proves the other half of least privilege, and it proves it *after* a
rotation — which is the moment a policy is most likely to have been widened by
accident, because somebody had to touch those paths to make the new value flow.

| | identity | verb | path | HTTP | exit |
|---|---|---|---|---|---|
| 4.1 CHECK 3 | `ansible` | **write** | `secret/data/ansible/become` | `PUT` → 403 | 2 |
| 4.2 CHECK 6 | `terraform` | **read** | `secret/data/ssh/deploy` | `GET` → 403 | 2 |

Different identity, different verb, different path, and one that only means
something once the key behind it has been replaced.

```bash
cd ~/vault-iac-lab
source ~/.vault-lab/env.sh

# a real terraform AppRole token - a denial measured with the operator's token
# proves what the operator cannot do, which is not the question
RID=$(vault read  -field=role_id     auth/approle/role/terraform/role-id)
SID=$(vault write -f -field=secret_id auth/approle/role/terraform/secret-id)
TF=$(vault write -field=token auth/approle/login role_id="$RID" secret_id="$SID")

# the SAFE half FIRST. It must print exactly: deny
VAULT_TOKEN="$TF" vault token capabilities secret/data/ssh/deploy

# the contrast: the PUBLIC half, which terraform is meant to have, at its NEW
# fingerprint - proof this is being asked after the rotation, not before
VAULT_TOKEN="$TF" vault kv get -field=public_key secret/ssh/deploy-pub \
  | ssh-keygen -lf /dev/stdin

# THIS is the command that must fail
VAULT_TOKEN="$TF" vault kv get secret/ssh/deploy ; echo "exit code: $?"

VAULT_TOKEN="$TF" vault token revoke -self
```

```text
MEASURED ON HARDWARE, 2026-08-25 - run by the operator, before the keypair was
rotated. A zero exit code here is a failed lab, not a passed test.

deny

Error reading secret/data/ssh/deploy: Error making API request.

URL: GET http://127.0.0.1:8200/v1/secret/data/ssh/deploy
Code: 403. Errors:

* 1 error occurred:
        * permission denied

exit code: 2
```

The fingerprint line is missing from that paste because the run above skipped
the public-half contrast. Add it back when you screenshot this **after**
`make rotate-keys`: the point of running this denial in 4.2 rather than
re-citing Phase 1's is that the key behind it has since been replaced, and the
fingerprint on the line before the 403 is what shows that.

The three lines that are Vault's: **`URL: GET`**, **`Code: 403`**,
**`permission denied`**. `GET`, not `PUT` — that one word is the whole
difference from 4.1's CHECK 3, and it is the CLI's own wording for a read.

**The capability check is not decoration.** `make verify4` runs exactly this as
CHECK 6, and it asks `vault token capabilities` *before* attempting the read. If
the answer is anything other than `deny`, the read might **succeed** — and a
successful read here puts a private key on your terminal and into the scrollback
of whatever is recording your demo. A must-fail test that damages you when it
does not fail is a bad test, so the destructive form only runs once the
non-destructive form agrees.

The same denial through Terraform itself, which is the tool that would actually
be running in a pipeline:

```bash
make tf-deny
```

### 7.2 Troubleshooting — Phase 4.2

These are new. §3.6 has eight more, for the become-password path.

| Symptom | Cause | Fix |
|---|---|---|
| You rotated, but the host still has the **old** password | The container has started since the last play. The image's init script overwrites the deploy password with a random 8-character value on **every** start, and re-appends `NOPASSWD`. Check `docker inspect -f '{{.State.StartedAt}}' vault-lab-ssh-target` — **not** `RestartCount`, which stays 0 through a daemon-level restart | `source ./scripts/ansible-approle-env.sh && make ansible-run`. This is the compliance run working, not a defect. Then re-run `make verify4` |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` / `Host key verification failed` right after a key rotation | The container was **replaced**, so it generated new SSH host keys, and `StrictHostKeyChecking=accept-new` correctly refuses a *changed* key. It is doing its job | `ssh-keygen -R '[127.0.0.1]:2222' -f ~/.vault-lab/known_hosts`, then re-run the play. `make rotate-keys` does this itself, but only when it observed a replacement. Delete the `known_hosts.old` it leaves behind |
| PLAY 2: *accepts neither the current nor the previous version* | The host is **outside the rotation window**. It holds a password Vault no longer remembers — either it missed two rotations, or you closed the window while it was behind, or `strand-demo` put it there | Out of band only: `make strand-recover`, then `source ./scripts/ansible-approle-env.sh && make ansible-run`. In production this is the console or the hypervisor. See §5.4 — this failure is an intended outcome, not a bug |
| `terraform plan` wants to **replace** the container and you did not expect it | Any change to an element of `docker_container.env` forces replacement — `PUBLIC_KEY` is one, but so is a change to `ssh_target_user` or `ssh_target_port`. It can also mean the running container drifted from state | `terraform -chdir=terraform show -json tfplan \| jq '.resource_changes[] \| select(.address=="docker_container.ssh_target") \| .change.replace_paths'`. That names the attribute. If it says `env` and you did not rotate a key, compare `docker inspect` against `secret/ssh/deploy-pub` before applying |
| The deploy key works during `make ansible-run` but `ssh deploy@127.0.0.1 -p 2222` from a fresh shell says `Permission denied (publickey)` | **Working as designed.** The key is never written to disk. `ansible-approle-env.sh` starts a throwaway `ssh-agent` and exports `SSH_AUTH_SOCK` into *that* shell only, and PLAY 1 loads the key with a 900-second TTL. A new shell has no agent, no `SSH_AUTH_SOCK`, and there is no key file to fall back on | Re-`source ./scripts/ansible-approle-env.sh` in the shell you want to use, or accept it. `verify-phase3.sh` CHECK 5 proves both halves: the key authenticates, and no key file exists anywhere |
| `make close-window` refuses: *N consumer(s) could not be inspected* | The inventory names a host this machine cannot reach with `docker exec`, so its live state is unknown. An uninspectable consumer is not a caught-up consumer | Do not use `--yes` to get past it. §5.3: make it inspectable, require an attestation, or soft-`delete` and wait a change window before destroying |
| `make rotate-keys` refuses at CHECK 0: *the keypair has DRIFTED before this rotation started* | `secret/ssh/deploy-pub` does not match the public half of `secret/ssh/deploy`. Usually `configure.sh --rotate` was run without `configure-phase2.sh` afterwards — that is exactly what `make rotate-keys-vault-only` does, on purpose | `./scripts/configure-phase2.sh`, then re-run. Rotating on top of an existing drift is unmeasurable: you could not tell which mismatch the rotation caused |
| `make tf-plan` shows **no change at all** after step 1 and step 2 | The public key in Vault did not actually move. Check `vault kv metadata get secret/ssh/deploy-pub` — if `current_version` did not advance, `configure-phase2.sh` decided the value already matched | Compare fingerprints directly: `vault kv get -field=public_key secret/ssh/deploy \| ssh-keygen -lf /dev/stdin` against the same for `-pub`. If they match and both are old, step 1 did not run |
| The play fails at *Bootstrap python3 on the target* after a replacement | The new container has no `python3` and `apk add` needs network. A fresh container with no DNS or no egress cannot install it | `docker exec vault-lab-ssh-target sh -c 'apk add --no-cache python3'` by hand and read the error. This is a container networking problem, not a Vault or Ansible one |
| `sha256sum -c phase4-manifest.sha256` reports `docs/phase4-rotation.md: FAILED` after applying the 4.2 patches | Expected during the merge and only then: `patch-42-docs.sh` rewrites the file and amends the manifest in the same run. A FAILED line **after** the patch finished means something else edited it | Re-run `bash .../patch-42-docs.sh`. It is idempotent and re-amends the manifest. If it still fails, `git diff -- docs/phase4-rotation.md` |

### 7.3 Screenshot this — Week 4, days 3–4

1. **`make tf-plan` showing `# forces replacement` on the `env` line**, next to
   the `jq` output showing `"replace_paths": [["env"]]`. Prose and data saying
   the same thing. This is the single most defensible screenshot in the phase.
2. `make rotate-keys` **CHECK 1 — BEFORE** and **CHECK 2 — AFTER** side by
   side: four fingerprints, all four changed, Vault and host equal on both rows.
   Note that unlike §3's table, nothing here is redacted — these are public keys.
3. The line `the container was REPLACED  9c1f8b3a2d04 -> 4e77a1c95b62`, and the
   `ssh-keygen -R` step firing **because** of it.
4. **`prove_become_survived_replacement`**: the become version *unchanged*, and
   the host back on it. That is keys-first-become-second, measured.
5. The `make tf-clean-leases` output: `leftover database logins: 0`, after two
   Terraform walks. The rotation cleaned up after itself.
6. **`make close-window`** — the consumer table, the verdict, and the refusal to
   destroy without `--yes`. Then `make close-window-yes` reporting `v2 is
   destroyed`.
7. **The stranded host**: the four PLAY 2 tasks from §5.4 ending in the fail
   task's message. This is the most interesting screenshot of the phase, because
   the failure is the point.
8. `make strand-recover` — break-glass working, and the script stopping halfway.
9. **The must-fail from §7.1, twice** — once before `make rotate-keys` and once
   after. Same `deny`, same `URL: GET` / `Code: 403` / `permission denied` /
   `exit code: 2`, and a **different fingerprint** on the line above it. The
   denial is the deliverable; the changed fingerprint is what makes it a *4.2*
   deliverable rather than a re-run of Phase 1.
10. `make verify-all` ending in **59 passed / 0 failed / 0 skipped**, with
    section I now showing CHECKs 1–6 and a clean `git status`.

### 7.4 Run this in WSL — Phase 4.2

> **This is the checklist of the first installation, in August 2026.** It
> copies files from the laptop's D: drive. They are not in this repository and
> nobody needs them: what they installed is already here. To build the lab, use
> the README or `./tools/lab.sh week4.2`.

> **Where this lab actually is, 2026-08-25.** `secret/ansible/become` is at v3
> and **v2 is already DESTROYED** — the window is closed. A `make tf-plan` has
> been run to confirm §6.1, which left one 1h database login leased and a stale
> `terraform/tfplan` on disk. `ssh-keygen -R` has been run against a container
> that was never replaced, which cost nothing here (the host key it re-learns is
> the same one) but spent `accept-new`'s refusal for one connection and left a
> `~/.vault-lab/known_hosts.old`. Steps 2 and 11 below exist because of those
> three facts.

```bash
# -- 1. Confirm the baseline you are starting from -----------------
cd ~/vault-iac-lab
source ~/.vault-lab/env.sh
make verify-all 2>&1 | tail -3      # expect 59 passed / 0 failed / 0 skipped
git log --oneline -1                # expect tag phase4.1-verified
sha256sum -c phase4-manifest.sha256 | grep -c FAILED    # expect 0

# -- 2. Sweep what confirming section 6 left behind ----------------
#   Every terraform walk mints a 1h PostgreSQL login and Terraform's
#   close does not revoke the lease - threat-model row 19. One plan,
#   one orphan. Screenshot make tf-leases BEFORE this if you want the
#   contrast; it is a good slide.
make tf-leases
make tf-clean-leases
rm -f terraform/tfplan ~/.vault-lab/known_hosts.old

# -- 3. The shared library first, then the ONE new file ------------
#   install-42-files.sh refuses to run until scripts/lib/common.sh
#   carries the 4.2 helpers, because strand-demo.sh sources them.
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.2/patch-42-common-lib.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.2/install-42-files.sh

# -- 4. The remaining patch scripts, in this order ------------------
#   Each touches ONE file, checks its anchors, refuses to guess, re-runs
#   the relevant validation and amends phase4-manifest.sha256. All are
#   safe to run twice.
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.2/patch-42-rotate-and-verify.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.2/patch-42-verify-phase4.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.2/patch-42-makefile.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.2/patch-42-verify-all.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.2/patch-42-threat-model.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.2/patch-42-docs.sh

# -- 5. Look at what changed BEFORE you trust any of it ------------
git status --short
#   expect exactly 1 new file and 8 modified:
#     ??  scripts/strand-demo.sh
#     M   Makefile
#     M   docs/phase4-rotation.md
#     M   docs/threat-model.md
#     M   phase4-manifest.sha256
#     M   scripts/lib/common.sh
#     M   scripts/rotate-and-verify.sh
#     M   scripts/verify-all.sh
#     M   scripts/verify-phase4.sh
#   If any OTHER file is modified, stop.

# -- 6. File-level checks. No Docker, no Vault needed --------------
make verify-static
make help | grep -E "rotate-keys|window|strand"

# -- 7. COMMIT NOW. Before any rotation. ---------------------------
#   CHECK 0 of rotate-and-verify.sh REFUSES a dirty tree, deliberately:
#   the zero-touch claim is "the tree is still clean AFTER", and that
#   sentence proves nothing unless it was clean BEFORE.
chmod -x docs/phase4-rotation.md docs/threat-model.md
git add -A
git commit -m "Phase 4.2 - SSH keypair rotation and closing the rotation window"

# -- 8. terraform MUST be initialised before you rotate -------------
#   Skipping this fails at step 3 of the rotation, AFTER a new key is
#   already in Vault. CHECK 0 refuses without it, for that reason.
make tf-init

# -- 9. See what the key rotation would do, without doing it --------
make rotate-keys-plan

# -- 10. Rotate the keypair. This REPLACES the container. -----------
#   Safe with the become window closed: the replacement comes back with
#   passwordless sudo, so PLAY 2 never needs a fallback. The closed
#   window costs you nothing here - it would only bite a host that was
#   NOT replaced and was behind.
make rotate-keys
make verify4

# -- 11. The must-fail, by hand, AFTER the key has changed ---------
#   You already measured the 403 before the rotation. Repeat it now:
#   the point of running it in 4.2 is that the key behind it moved, and
#   the fingerprint line is what proves that.
RID=$(vault read  -field=role_id     auth/approle/role/terraform/role-id)
SID=$(vault write -f -field=secret_id auth/approle/role/terraform/secret-id)
TF=$(vault write -field=token auth/approle/login role_id="$RID" secret_id="$SID")
VAULT_TOKEN="$TF" vault token capabilities secret/data/ssh/deploy   # expect: deny
VAULT_TOKEN="$TF" vault kv get -field=public_key secret/ssh/deploy-pub \
  | ssh-keygen -lf /dev/stdin        # the NEW fingerprint. Compare with Phase 3.
VAULT_TOKEN="$TF" vault kv get secret/ssh/deploy ; echo "exit code: $?"
#   expect: Code: 403 ... permission denied ... exit code: 2
VAULT_TOKEN="$TF" vault token revoke -self

# -- 12. Re-open a window, then close it WITH the measurement ------
#   v2 is already destroyed, so make close-window would just say so.
#   Rotating the become password once more opens a new window with v3
#   as N-1, which is what makes step 13 a demonstration instead of a
#   no-op. Keys first, become second - which is the order you are in.
make rotate                # v3 -> v4. v3 stays readable: window OPEN.
make close-window          # measures every consumer. Destroys NOTHING.
make close-window-yes      # IRREVERSIBLE. Only if the line above said it is safe.

# -- 13. The stranded host. Break it on purpose, then get it back. --
make strand-status
make strand-demo
source ./scripts/ansible-approle-env.sh && make ansible-run   # MUST FAIL
make strand-recover
source ./scripts/ansible-approle-env.sh && make ansible-run   # now succeeds

# -- 14. COMMIT AND TAG FIRST. The gate comes after. ---------------
#   verify-all section G checks that the working tree is CLEAN. Run the
#   gate before this step and that check can only SKIP - you get
#   "58 passed / 0 failed / 1 skipped" and a tag sitting on a commit
#   that no full run has ever scored 59/0/0.
#
#   The gate says the TAGGED state is good, so it has to run ON the
#   tagged state. A verification taken before the commit describes a
#   tree that no longer exists by the time anyone reads the number.
git status --short           # 1 new file + 8 modified, nothing else
make scan
git add -A
git commit -m "Phase 4.2 - SSH keypair rotation and closing the rotation window"
git tag phase4.2-verified

# -- 15. THE GATE. This is the only status that counts -------------
make verify-all
#   expect sections A-I, 59 passed, 0 failed, 0 skipped, and section G
#   reading "working tree clean" rather than "N uncommitted change(s)".
git status --porcelain       # must print NOTHING
git log --oneline -3
```

**Then stop.** 4.3 is the operator identity that replaces the root token,
incident response with the audit-log queries, and the README rewrite. It builds
on the output of step 14.

### 7.5 What was actually validated in 4.2

Checked before the first run, without Docker or Vault:

| Check | Result |
|---|---|
| `bash -n` on `scripts/strand-demo.sh` and on all seven 4.2 patch scripts | clean |
| `shellcheck -x -s bash` on every patched script, against the real `scripts/lib/common.sh` | clean |
| Patches applied to a reconstruction of the tree — the Phase 3 tarball, all six `fix-phase3-rev2*.sh`, the four 4.1 patch scripts and `fix-phase41-rev{a,b,c}.sh` — then applied **again** | idempotent; identical sha256 after both runs; every anchor matched exactly once |
| The reconstruction's `phase4-manifest.sha256` | 47 entries, matching what `sha256sum -c` reports |
| `make -n` on `rotate`, `rotate-plan`, `rotate-keys`, `rotate-keys-plan`, `rotate-keys-vault-only`, `close-window`, `close-window-yes`, `strand-demo`, `strand-recover`, `strand-status`, `verify4` | all parse and resolve |
| `make -n rotate` after patching | byte-identical to before: `./scripts/rotate-and-verify.sh` |
| Every Makefile recipe line begins with a real tab | verified byte-wise |
| The `CHECKS=()` array order in `verify-phase4.sh` | 1, 2, 3 unchanged; 4, 5, 6 appended |
| `--help` on `rotate-and-verify.sh`, `verify-phase4.sh`, `verify-all.sh`, `strand-demo.sh` | all run |
| `strand-demo.sh` with no flag | refuses and prints usage |
| `ssh_fingerprint_of` against `ssh-keygen -l` on a throwaway ED25519 keypair | agrees |
| `EXPECTED_FILES` (48) against `phase4-manifest.sha256` (48) and against the tree | agree, no duplicates, every path exists |
| `docs/threat-model.md` table structure | rows 1–38, no duplicates, every row exactly 5 columns |
| `detect-private-key` blacklist literals in anything added | none |
| Markdown fences and table rows in this document | balanced, well formed |

Measured **on hardware by the operator** on 2026-08-25, before the keypair was
rotated, and recorded above rather than predicted:

| Claim | Result |
|---|---|
| The deprecation warning fires in `terraform/main.tf` too, not only in `insecure-demo` | **Confirmed** — `data.vault_kv_secret_v2.deploy_pub`, `main.tf line 58`. §6.1 |
| `hashicorp/vault ~> 5.9` exposes `ephemeral_resource_schemas` | **Confirmed** — the replacement §6 points at is real. §6.1 |
| `terraform` cannot read `secret/data/ssh/deploy`: `deny`, `URL: GET`, `Code: 403`, `permission denied`, exit **2** | **Confirmed**, verbatim. §7.1 |
| A `kv destroy` of N-1 with the host already on N leaves the play green, with the three window tasks `skipped` | **Confirmed** — `ok=11 changed=1 skipped=3` on the target |
| `hashicorp/vault ~> 5.9` exposes `ephemeral "vault_kv_secret_v2"` (and `vault_generic_secret`, and `vault_database_secret`, which this repo already uses) | **Confirmed** - 24 ephemeral types. It does not unblock `terraform/main.tf`. §6.1 |
| The plan REPLACES the container, and the attribute is `env` | **Confirmed** - `actions: delete,create`, `replace_paths: [["env"]]`, `Plan: 1 to add, 0 to change, 1 to destroy` |
| The plan will not show you the key: `env` renders as `(sensitive value)` | **Confirmed** - kreuzwerker/docker marks the attribute Sensitive. §4.1 |
| A replacement is detectable by container ID | **Confirmed** - `cb290cd72b67 -> e5e62b0fc658`, and `ssh-keygen -R` fired because of it |
| One Ansible run repairs everything the replacement destroyed | **Confirmed** - `changed=4` on the target: python3, the password, sudoers, the stamp. Exactly the four rows of §4.3 |
| All four fingerprints move together | **Confirmed** - Vault private, Vault public, `docker inspect`, and the stamp, all `SHA256:3P5V4bm2...` -> `SHA256:eUHXryt...` |
| The become password survives the factory reset without being rotated | **Confirmed** - v3 -> v3, and `shadow=db6284c145f1781e vault=db6284c145f1781e` afterwards. Keys first, become second |
| Zero touch holds across a container replacement | **Confirmed** - `git status --porcelain` EMPTY, manifest clean, stamp 13s newer than `StartedAt` |

**The key path numbers its checks 0-8**, and the numbers are its own - the
become path keeps 4.1's. Cite them as *rotate-keys CHECK n* to avoid collision
with `verify-phase4.sh`, which has a CHECK 3 of its own:

| | rotate-keys (`--keys`) | rotate (`--become`, 4.1) |
|---|---|---|
| 0 | preflight | preflight |
| 1 | BEFORE | BEFORE |
| 2 | AFTER | - |
| 3 | keypair changed, one source of truth | - |
| 4 | container REPLACED, and that is a PASS | AFTER |
| 5 | `secret/db/creds` rode along | new value reached the consumer |
| 6 | become password survived the reset | ZERO TOUCH |
| 7 | ZERO TOUCH | no drift during (StartedAt) |
| 8 | stamp is fresh | stamp is fresh |

Still not validated: the stranded-host failure in §5.4, and closing a window
with `make close-window` while it is actually open.


---

## 8. The operator identity, and killing root

### 8.1 What `policies=[root]` has been costing since Phase 1

Every `verify-all` run since Phase 1 has printed this line, and nobody looked at
it:

```
  PASS  operator token valid  policies=[root]
```

The word "operator" in that message is aspirational. The token is the one
`vault operator init` printed, it carries `root`, and `vault token lookup` says
`ttl=0` — it never expires. Every `configure*.sh`, every `verify-*.sh`, every
`rotate-and-verify.sh` mode and every `make` target in this repo has run as it.

That is not a small gap next to what the rest of the lab does. Phase 1 gave
Terraform and Ansible policies with five and seven paths. Phase 3 refused to let
Ansible **write** the password it **reads**, and `verify-phase4.sh` CHECK 3
proves the refusal with a 403. Meanwhile the identity that provisions all of it
holds every capability in the cluster, forever, in a file.

`docs/threat-model.md` row 1 has said so since day one: *3 of 5 shares + the
root token = total compromise of every secret this Vault will ever hold.*
Phase 4.3 removes the second half of that sentence.

### 8.2 Why `userpass`, and not AppRole

Every other identity in this repo is an AppRole, so the obvious move is a third
one. It is the wrong move, and the reason is worth saying out loud in a review.

**AppRole is machine authentication.** It is a RoleID staged on disk plus a
SecretID handed over by a broker at run time. This repo is strict about the
second half — `secret_id_ttl=10m`, `secret_id_num_uses=1`, response-wrapped,
minted fresh for every single walk — and that design only works because
*something else* is standing there holding a credential to mint with. That
something else is the operator.

There is no broker for a human at a keyboard. An operator AppRole means a
**long-lived SecretID sitting in `~/.vault-lab`**, which is exactly the thing
`tf-approle-env.sh` and `ansible-approle-env.sh` go to such lengths to avoid,
and it is a bearer credential with no name attached to it.

`userpass` is a human method: something the person knows, typed at a prompt,
never written down by the script that reads it. It also gives every request a
`display_name` of `userpass-operator` in the audit log — which is the field
query 1 of `scripts/incident-response.sh` uses to answer *who*, and it is the
reason a named human login beats a shared token even when only one human exists.

| | AppRole | userpass | OIDC |
|---|---|---|---|
| Credential at rest | RoleID + a SecretID that has to live somewhere | nothing | nothing |
| Second factor | none available | Vault's login-MFA, if this build exposes it | inherited from the IdP |
| Name in the audit log | `approle-<role>` | `userpass-operator` | the person's real identity |
| Deprovisioning | delete the role | delete the user | remove them from the group |
| Right answer here | no | **yes** | needs an IdP this lab does not have |

Which login-MFA this build exposes has not been verified. The binary itself has
the answer:

```bash
vault path-help sys/mfa/method
```

### 8.3 The policy, built from the scripts and not from memory

`vault/operator-policy.hcl` has **35 path blocks and no wildcards**. The list
did not come from HashiCorp's example policies or from what Phase 1 needed. It
came from this:

```bash
grep -nE '\bvault (kv|read|write|list|policy|token|lease|audit|operator|secrets|auth)' \
  scripts/*.sh scripts/lib/*.sh
```

Every surviving path is in the file, one at a time, with the script and line
that needs it written next to it. The groups:

| Group | Paths | Why it is there |
|---|---|---|
| Seeing what is mounted | `sys/mounts`, `sys/auth` | `read`, not `sudo`. `vault secrets list` and `vault auth list` in `configure.sh` and `configure-phase3.sh` |
| The four KV secrets | `secret/{data,metadata}/{db/creds,ssh/deploy,ssh/deploy-pub,ansible/become}` | Named one at a time. `secret/*` would have been one line and would also have granted every secret this Vault will ever hold |
| Closing the window | `secret/{destroy,delete,undelete}/ansible/become` | `--close-window --yes`, and the reversible soft-delete the same script recommends when a consumer cannot be inspected |
| The AppRoles | `auth/approle/role/{terraform,ansible}`, `.../role-id`, `.../secret-id` | `configure_role`, and both `*-approle-env.sh` helpers |
| The database engine | `database/config/pg-appdb`, `database/roles/terraform`, `database/rotate-root/pg-appdb` | `configure-phase2.sh`. `database/creds/terraform` is **not** granted — minting a login is Terraform's job |
| Leases | `sys/leases/lookup`, `.../lookup/database/creds/terraform`, `sys/leases/revoke`, `sys/leases/revoke-prefix/database/creds/terraform` | `make tf-leases`, `make tf-clean-leases`, `verify-phase2.sh` cleanup. Bound to the one prefix this lab creates leases under |
| Policy management | `sys/policies/acl/{tf-policy,ansible-policy}` write, `.../operator-policy` **read only** | `step_policies` in all three configure scripts. See §8.5 |
| Response wrapping | `sys/wrapping/wrap` | The `-wrap-ttl` header in both helper scripts |
| Token self-management | `auth/token/{lookup-self,renew-self,revoke-self}`, `sys/capabilities-self` | Duplicated from `default` on purpose, same reason `tf-policy.hcl` does it |
| Its own password | `auth/userpass/users/operator/password` | The password-only sub-path. **Not** the parent, which carries `token_policies` |

Two things are deliberately **not** in the file and are worth pointing at:

**Login endpoints.** `auth/approle/login` and `auth/userpass/login/*` are
unauthenticated in Vault — the token you are holding is irrelevant to them — so
granting them would be noise that looks like a grant.

**`database/creds/terraform`.** The operator writes the role that defines the
dynamic credential and never reads one. A compromised operator session
therefore leaves no PostgreSQL login behind.

### 8.4 The hard one: `sys/audit` is sudo-protected

`scripts/configure.sh` step 1 runs `vault audit list` and then, if the device is
absent, `vault audit enable file`. Both hit `sys/audit`, which HashiCorp
documents as a **sudo-protected** endpoint — even the read.

So the operator needs `sudo` on `sys/audit`. Except that `sudo` there also
carries **`delete sys/audit/file`**, which switches the audit device off. An
identity that can silently stop the only evidence trail is not meaningfully
weaker than root for anything §9 claims to be able to investigate. Granting it
would hollow out the phase from the inside.

**MEASURE IT BEFORE YOU BELIEVE IT.** "HashiCorp documents" and "true of the
binary in front of you" are different claims, and this decision turns on the
answer:

```bash
make operator-audit-probe        # ./scripts/configure-operator.sh --probe-audit
```

That builds a scratch policy granting `read` and `list` on `sys/audit` and **no
sudo**, mints a 2-minute token carrying only it, runs `vault audit list` with
that token, prints the result and the exit code, and deletes the scratch policy.
Three outcomes, and the script names all three:

| Result | What it means | What to do |
|---|---|---|
| `permission denied` | `sys/audit` is sudo-protected on this build | Nothing. That is what the design assumed |
| exit 0 | it is **not** sudo-protected here | Add `path "sys/audit" { capabilities = ["read"] }` and only that. Do NOT add `sys/audit/*` and do NOT add `sudo` |
| some other error | connectivity or path, not policy | Read the output; this is not an answer |

**THE DECISION: no `sudo`, anywhere.** Enabling an audit device becomes a
one-time root action, performed once at bootstrap before the first secret was
ever written. `configure.sh` step 1 now has a **third state**, and it does not
assume:

```
STATE 1  listed, device present   -> skip                (root path, unchanged)
STATE 2  listed, device absent    -> enable               (root path, unchanged)
STATE 3  LISTING REFUSED          -> probe it BEHAVIOURALLY
```

State 3 asks the better question. `vault audit list` tells you a device is
*mounted*. `scripts/lib/common.sh :: audit_device_live` tells you it is
**writing**:

1. take a UTC timestamp
2. make one harmless authenticated request (`auth/token/lookup-self`)
3. look for an audit entry **newer than that timestamp**

A device that is enabled and failing passes `vault audit list` and fails this.
If no new entry appears, `configure.sh` **refuses to continue** rather than
writing secrets into a Vault with no working trail. That refusal is the
compensating control, and `sed -n '/^step_audit() {/,/^}/p' scripts/configure.sh`
is where it lives.

### 8.5 The one escalation the operator keeps, named

All three `configure*.sh` scripts re-apply `tf-policy` and `ansible-policy`. The
brief for this identity is that it can run all three. Therefore it holds
`create`/`update` on `sys/policies/acl/tf-policy` and
`sys/policies/acl/ansible-policy`.

**That is two hops to root-equivalent, and no password is needed for either:**

1. widen `tf-policy` to grant `sudo` on `*`
2. mint a terraform SecretID — the operator holds `create` on
   `auth/approle/role/terraform/secret-id`
3. log in as a role that is now root-equivalent

It is not removable without breaking the brief. What bounds it is **detective,
not preventive**, and saying otherwise in a report would be overselling:

| Control | Where it lives |
|---|---|
| The operator cannot write its **own** policy — `sys/policies/acl/operator-policy` is `read` only — so it cannot widen itself in place and has to leave an AppRole login in the log next to the policy write | `vault/operator-policy.hcl` §7, asserted by CHECK 7 |
| Every write to `sys/policies/acl/` is a query | `./scripts/incident-response.sh policy-writes` |
| CHECK 7 asserts against the **LIVE** `tf-policy` and `ansible-policy` — not the files in git — that neither has grown `sudo`, a dangerous wildcard, or the paths its own must-fails depend on | `scripts/verify-phase4.sh` CHECK 7 |

The third one is the load-bearing one, and the word *live* is why. The file in
git is not what Vault enforces. A policy widened through the API and never
committed is invisible to `git diff` and visible to `vault policy read`.

Two more capabilities are refused outright and both are argued in the
DELIBERATELY ABSENT block at the end of the policy file:

- **`auth/token/create`** — this identity cannot mint tokens at all, so every
  token in the lab comes from a login and every one has a login line in the log.
- **`sys/audit-hash/file`** — the HMAC oracle. See §9.6; it is not a footnote,
  it is the reason a KV version number is not protected by being hashed.

### 8.6 The revocation, and the way back

`make revoke-root` measures and refuses. `make revoke-root-yes` does it. Two
targets, the same shape as `close-window` / `close-window-yes`: the irreversible
one has its own name and you have to type it.

Before it revokes anything, `--revoke-root --yes` **refuses unless**:

- `auth/userpass/users/operator` exists
- the operator can actually log in — you type the password, right there
- the resulting token carries `operator-policy` and not `root`
- that token can really read `secret/metadata/ansible/become`

Then it revokes, and then it **proves the revocation from the outside** by
trying `vault token lookup` with the dead token. A revoke that returned 0 and a
token that is actually dead are two different claims.

#### What revocation does NOT do

> `~/.vault-lab/init.json` is **exactly as dangerous afterwards**. Three of its
> five shares still reconstruct a root token with `vault operator generate-root`.
> The risk MOVED — from a bearer token anyone reading the file could replay, to
> a ceremony someone has to perform — and it did not vanish.

`verify-phase4.sh` CHECK 8 prints that paragraph on **every run**, so the
number is never quoted without it. It is `docs/threat-model.md` rows 42 and 44.

#### The ceremony, and it is a deliverable

Findable at 3am without remembering which document it is in:

```bash
make recover-root        # ./scripts/configure-operator.sh --recovery
```

It needs no token. It needs the quorum — which is the whole design.

**Vault 2.0 added a condition.** `generate-root` now answers `403` to a caller
without a token, whatever shares it holds
([important changes, 2.0.0](https://developer.hashicorp.com/vault/docs/updates/important-changes)),
and the operator's token is refused too. Step 0 opens the ceremony in Vault's
configuration file, and step 5 closes it again.

```bash
# 0. open the ceremony. The restart seals Vault; make resume unseals it.
echo 'enable_unauthenticated_access = ["generate-root"]' >> vault/config.hcl
docker restart vault && make resume

# 1. start it. Prints a Nonce and a one-time OTP. WRITE BOTH DOWN;
#    the OTP is shown once and it is what decodes the result.
vault operator generate-root -init

# 2. supply three shares. Run this THREE times, one share each time,
#    pasting the same nonce. It prompts for the key.
vault operator generate-root -nonce=<nonce>
#    The third one prints "Encoded Token".

# 3. decode it with the OTP from step 1.
vault operator generate-root -decode=<encoded token> -otp=<otp>

# 4. use it, then GIVE IT BACK.
export VAULT_TOKEN=<the decoded token>
./scripts/configure-operator.sh          # policy, and a new password
vault token revoke -self

# 5. close it. Do not leave without this one.
sed -i '/enable_unauthenticated_access/d' vault/config.hcl
docker restart vault && make resume
vault operator generate-root -init       # must answer 403 again
git status --short                       # must print nothing

# abandon a half-finished ceremony:  vault operator generate-root -cancel
# is one in progress?                vault operator generate-root -status
```

**Rehearsed on Vault 2.0.4 on 2026-12-24, all six steps.** Without step 0 it stops
at step 1 with `permission denied`, which is what the August version of this page
would have run into. After a Vault upgrade, confirm the flag names while it is not
3am:

```bash
vault operator generate-root -help
```

This is the way back if `operator-policy` turns out to be short by one path
after root is gone. Which brings us to the thing that makes that unlikely.

### 8.7 The four things that break, and what fixes each

| # | What breaks | Why | Fixed by |
|---|---|---|---|
| 1 | `source ~/.vault-lab/env.sh` and every script fails with "token rejected" | The file holds the revoked root token | `scripts/operator-env.sh` rewrites `env.sh` with an 8-hour operator token. Everything that says `source ~/.vault-lab/env.sh` keeps working |
| 2 | **`make resume` unseals and THEN dies** before writing `env.sh` | `bootstrap.sh` read `.root_token` and `die()`d when it was null, then handed it to `vault token lookup` and `die()`d when it was rejected. After the revocation one of those is always true | `patch-43-bootstrap.sh`. Both become a named, non-fatal `ROOT_DEAD` state. `step_write_env` keeps a still-valid operator token, or writes a token-less `env.sh` that still exports `VAULT_ADDR` |
| 3 | `init.json` is not devalued | 3 of 5 shares still reconstruct root | Nothing fixes it. §8.6, threat-model rows 42 and 44, and CHECK 8's standing caveat |
| 4 | A policy short by one path is invisible until the next rotation | Reading a policy file is not a test | **§8.9 step 6.** Run every configure script and every rotate mode as the operator, BEFORE the revocation, while root can still fix it |

Item 4 is the one that matters. `make operator-probe` prints a capability table
and it is worth reading, but a table is a claim about a policy — running the lab
is a fact about the lab. The checklist puts the proof before the revocation for
exactly this reason.

`make seal` also stops working: `sys/seal` is sudo-protected and the operator
has no sudo. The target now says so and names the alternative that needs no root
token at all:

```bash
cd vault && docker compose --profile prod stop vault   # it comes back sealed
```

### 8.8 VERIFICATION BLOCK — the command that MUST FAIL

Different from all five earlier must-fails: those are KV reads and writes
measured from a **machine** identity's point of view. This one is the
**operator's** own, and it is the sudo-protected path §8.4 refused.

Non-destructive: it lists, it does not change anything, and if it ever succeeds
nothing is damaged — the lab is just wrong, loudly.

> **RUN IT AS THE OPERATOR OR IT PROVES NOTHING.** A root token can always
> list audit devices, so `vault audit list` returning `exit code: 0` is the
> expected, correct answer *before* Phase 4.3 is applied — and it is worth
> keeping as the BEFORE half of the contrast. It becomes a proof only once
> `operator-env.sh` has been sourced. The first line of the block is not
> optional decoration.

```bash
source ./scripts/operator-env.sh

# WHO AM I. Run this first, every time. If it says root, or if it errors,
# stop here - everything below is measuring the wrong identity.
vault token lookup -format=json | jq -r '.data | {display_name, policies, ttl}'

# THIS is the command that must fail
vault audit list ; echo "exit code: $?"
```

EXPECTED OUTPUT — the passing contrast:

```json
{
  "display_name": "userpass-operator",
  "policies": [
    "default",
    "operator-policy"
  ],
  "ttl": 28800
}
```

EXPECTED OUTPUT — the denial:

```
Error listing audit devices: Error making API request.

URL: GET http://127.0.0.1:8200/v1/sys/audit
Code: 403. Errors:

* permission denied

exit code: 2
```

**The three things to check**, because the first line is the CLI's own wording
and can change between versions: `URL: GET .../v1/sys/audit`, `Code: 403` with
`permission denied`, and `exit code: 2`.

A root token can always list audit devices. This one cannot, and that is the
proof — the same shape as the other five, measured from the identity being
denied.

**If you get `exit code: 0` and a table listing `file/`,** you are still holding
a root token. That is not this check failing; it is this check working, and
saying Phase 4.3 is not finished. Two questions it does NOT answer while you are
root: whether `sys/audit` needs `sudo` (root has it implicitly — that is what
`make operator-audit-probe` measures), and whether the operator is scoped (that
is CHECK 7). The `file/` row does confirm one useful thing: the audit device is
mounted at `file/`, so `file` is the correct device name for every
`sys/audit-hash/<device>` call in §9.7.

The automated form is `make verify4` CHECK 7, which asserts the same thing plus
eleven other paths that must report `deny`, and CHECK 8, which asserts the root
token is dead.

### 8.9 Troubleshooting — Phase 4.3

| Symptom | Cause | Fix |
|---|---|---|
| `make resume` unseals, then `token rejected` and no `env.sh` | `patch-43-bootstrap.sh` was not applied, or was applied after the revocation | `bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-bootstrap.sh`, then `make resume` again |
| `configure.sh` dies at step 1 with `permission denied` on `sys/audit` | `patch-43-configure.sh` was not applied — step 1 still has only two states | Apply it. Confirm the third state exists: `sed -n '/^step_audit() {/,/^}/p' scripts/configure.sh` |
| `refusing to configure secrets with no working audit trail` | The device really is not writing. Not a false alarm | `make logs`; check the `vault-logs` volume still exists. With root: `vault audit list` |
| `make verify-all` fails CHECK 8 and nothing else | Root is still alive. **This is the forcing function working** | Finish §8.9's checklist through step 8, then re-run |
| CHECK 7 says *N declared capabilities are NOT live* | `vault/operator-policy.hcl` was edited and never applied | `./scripts/configure-operator.sh` re-applies it. Tokens minted before that still carry the old list — `source ./scripts/operator-env.sh` again |
| `make operator-probe` says *does NOT carry operator-policy* | Your `VAULT_TOKEN` is stale or is still root | `source ./scripts/operator-env.sh` |

---

## 9. Incident response: a compromised credential

The scenario, concretely: **the operator password is on a sticky note in a photo
someone posted.** Or a laptop was taken. Or `make ansible-leak` was run on a
shared screen. What now?

### 9.1 Detect

Everything below runs from `scripts/incident-response.sh`, against
`/vault/logs/audit.log` inside the container, through the same `audit_tail()`
helper the verify scripts use. It needs **no token** and Vault need not be
unsealed: the log is read from the filesystem, not through the API.

```bash
make incident                                  # all eight queries
./scripts/incident-response.sh --help          # one at a time
./scripts/incident-response.sh --lines 20000 mints
```

**Two rules are in every single query, and both have already bitten this repo.**

```
1.  A query that answers "what HAPPENED" must EXCLUDE errors:

        and ((.error // "") == "")

    NOT `and (.error | not)`. In jq only null and false are falsy, so an
    empty string is TRUTHY and `| not` on it is false - a SUCCESSFUL
    record with .error == "" gets dropped and the query fails CLOSED
    while looking like it worked. `(.error // "") == ""` treats both null
    and "" as success, which is what the log means.

    4.1 shipped a rotation query without an error filter and it listed a
    REFUSED write as a completed rotation.

2.  audit_tail reads a TAIL. Every count is a LOWER BOUND and it SHRINKS
    as the log grows - the wrong direction to be wrong in. On 2026-08-24
    the rotation block printed three lines; on 2026-08-25 it printed two,
    because the create of v1 had scrolled past 4000 entries. Nothing was
    deleted. Every block names the window it read.
```

### 9.2 The eight queries

| # | Question | Errors | The signal |
|---|---|---|---|
| 1 | Who read a named secret, and when | excluded | A read by anything **other** than the identity meant to consume it. Not the count |
| 2 | Every denial | **kept** | The five deliberate must-fails appear on every verify run. The finding is a denial from an identity with no reason to be asking |
| 3 | Every login | excluded | ONE per `ansible-playbook` run, ONE per terraform **walk**. Two within a second from a single play means a lookup is being re-evaluated |
| 4 | Every SecretID mint, bucketed per minute | excluded | 1–3 a minute is a human running things. **Ten in a minute with nobody at the keyboard is harvesting** |
| 5 | Every ACL policy write | excluded | Three per configure run. A `tf-policy` write with **no configure run behind it** is §8.5's escalation being used |
| 6 | Every rotation | excluded | `ansible-policy` or `tf-policy` on a write line means CHECK 3's asymmetry has broken |
| 7 | Every destroyed KV version | excluded | Only `make close-window-yes` destroys anything. A destroy with no close-window behind it is an incident |
| 8 | Every dynamic DB credential + lease | excluded | A mint with no matching revoke is an orphan (row 19), not an attack. `make tf-clean-leases` |

The queries themselves, so they can be lifted into a SIEM rule:

```bash
# 1 - who read a named secret, and when
audit_tail 4000 | jq -c --arg p "secret/data/ansible/become" \
  'select(.type=="response" and .request.path==$p
          and .request.operation=="read" and ((.error // "") == ""))
   | {time, who:(.auth.display_name // "-"), policies:(.auth.policies // []),
      accessor:(.auth.accessor // "-"), from:(.request.remote_address // "-")}'

# 2 - every denial. The ONLY query here that keeps errors.
audit_tail 4000 | jq -c \
  'select(.type=="response" and ((.error // "") != ""))
   | {time, path:.request.path, op:.request.operation,
      who:(.auth.display_name // "-"), policies:(.auth.policies // []), error}'

# 3 - every login, approle and userpass
audit_tail 4000 | jq -c \
  'select(.type=="response"
          and (.request.path=="auth/approle/login"
               or (.request.path|test("^auth/userpass/login/")))
          and ((.error // "") == ""))
   | {time, via:.request.path, policies:(.response.auth.policies // []),
      accessor:(.response.auth.accessor // "-"),
      ttl:(.response.auth.lease_duration // 0)}'

# 4 - every SecretID mint. A BURST is harvesting.
audit_tail 4000 | jq -c \
  'select(.type=="response"
          and (.request.path|test("^auth/approle/role/[^/]+/secret-id$"))
          and ((.error // "") == ""))
   | {time, role:(.request.path|capture("^auth/approle/role/(?<r>[^/]+)/secret-id$").r),
      who:(.auth.display_name // "-"), wrapped:(.response.wrap_info != null)}'

# 5 - every ACL policy write. Both spellings: modern Vault writes
#     sys/policies/acl/<name>, older builds used sys/policy/<name>.
audit_tail 4000 | jq -c \
  'select(.type=="response" and (.request.path|test("^sys/polic(y|ies/acl)/"))
          and (.request.operation=="create" or .request.operation=="update"
               or .request.operation=="delete")
          and ((.error // "") == ""))
   | {time, path:.request.path, op:.request.operation,
      who:(.auth.display_name // "-"), policies:(.auth.policies // [])}'

# 6 - every rotation
audit_tail 4000 | jq -c \
  'select(.type=="response"
          and (.request.path=="secret/data/ansible/become"
               or .request.path=="secret/data/ssh/deploy"
               or .request.path=="secret/data/ssh/deploy-pub"
               or .request.path=="secret/data/db/creds"
               or (.request.path|test("^database/rotate-root/")))
          and (.request.operation=="create" or .request.operation=="update")
          and ((.error // "") == ""))
   | {time, path:.request.path, op:.request.operation,
      who:(.auth.display_name // "-"), policies:(.auth.policies // [])}'

# 7 - every destroyed KV version
audit_tail 4000 | jq -c \
  'select(.type=="response" and (.request.path|test("^secret/(destroy|delete|undelete)/"))
          and ((.error // "") == ""))
   | {time, path:.request.path,
      versions:(.request.data.versions // "<not in .request.data>"),
      who:(.auth.display_name // "-")}'

# 8 - every dynamic PostgreSQL credential, with its lease
audit_tail 4000 | jq -c \
  'select(.type=="response" and .request.path=="database/creds/terraform"
          and ((.error // "") == ""))
   | {time, who:(.auth.display_name // "-"),
      lease:(.response.secret.lease_id // .response.lease_id // "<none in this record>"),
      ttl:(.response.secret.lease_duration // .response.lease_duration // 0)}'
```

**`.auth.accessor` is the join key**, not the timestamp. Two things can happen in
the same second; one accessor is one session. Take an accessor out of query 3
and grep it through the rest to get everything that session did.

### 9.3 Decide

| Evidence | Decision |
|---|---|
| A mint burst (query 4) with no human at the keyboard | Assume the operator credential is compromised. Rotate everything |
| A `sys/policies/acl/` write with no configure run behind it (query 5) | Assume root-equivalent. Recovery ceremony, re-apply both machine policies from git, then rotate |
| A read of `secret/data/ssh/deploy` by anything but `approle-ansible` (query 1) | The private key is compromised. `make rotate-keys` |
| Only expected denials (query 2), nothing else anomalous | No incident. Say so, and say what window you looked at |

### 9.4 Rotate

The order is §2's, unchanged, and 4.1 and 4.2 already built every step:

```bash
source ./scripts/operator-env.sh
make rotate-keys        # SSH keypair. REPLACES the target container.
make rotate             # become password, through the window
make close-window       # measure every consumer. Destroys nothing.
make close-window-yes   # only if the measurement says 0 behind, 0 uninspectable
make tf-clean-leases    # every dynamic PostgreSQL login Vault still tracks
make verify-all
```

If the **operator** credential is what leaked, rotate that too — and note that
its password can be changed without root, because `operator-policy` carries
`auth/userpass/users/operator/password` and deliberately not the parent path:

```bash
vault write auth/userpass/users/operator/password password=-   # reads stdin
```

### 9.5 Blast radius

| Credential | What it reaches | Bounded by |
|---|---|---|
| A terraform SecretID | one 60m token, `tf-policy`'s 11 paths, one 1h PostgreSQL login | `secret_id_num_uses=1`; the lease dies on its own |
| An ansible SecretID | one 60m token, the private key and the become password | same |
| The **become password** | root on `vault-lab-ssh-target` | the rotation window; `make rotate` |
| The **private key** | SSH as `deploy` on that host | `make rotate-keys`, which replaces the container |
| A **dynamic DB credential** | `appdb` as a member of `app_owner`, for 1h | the lease |
| The **operator password** | everything above, plus both machine policies (§8.5) | detection only |
| **3 of 5 unseal shares** | everything, forever, through `generate-root` | nothing in this lab |

### 9.6 Can the audit log say WHICH KV version was read?

This matters more than it looks. 4.2's entire close-window argument is *destroy
N-1 once every consumer is on N*. The audit log is the only thing that could
answer, **after the fact**, whether anybody was still reading N-1.

A KV v2 read of an old version is `GET /v1/secret/data/<p>?version=3`. The
version is a **query parameter, not part of the path** — so `.request.path` is
byte-identical for a read of v1 and a read of v9, and the whole question lives
or dies on whether `.request.data` carries it.

**Do not reason about this. Measure it:**

```bash
source ./scripts/operator-env.sh
./scripts/incident-response.sh kv-version-probe
```

That produces a real read of an old version — of `secret/ssh/deploy-pub`,
chosen because it holds a **public** key and nothing else, so the measurement
never puts a private value on a pipe — and then runs the jq that looks for it,
on **both** record types, because a query parameter (if recorded at all) is
recorded on the request:

```bash
vault kv get -version=1 -field=public_key secret/ssh/deploy-pub

audit_tail 200 | jq -c \
  'select(.request.path=="secret/data/ssh/deploy-pub")
   | {type, op:.request.operation, data:.request.data}'
```

**Read `.data`. There are exactly three answers, and the script names all three.**

**(a) `data` is null, or has no `version` key.** The version is not in the log.
Then — and say this plainly in the report — *"nobody was still reading the
retired credential"* is **NOT a claim this lab can make retrospectively**. It can
only be made **prospectively**, by measuring consumers **before** the destroy —
which is exactly what `make close-window` does and exactly why it refuses
without `--yes`. The measurement is the control precisely because the log is
not one.

**(b) `data.version` is a long `hmac-sha256:...` string.** It IS recorded, and
it is HMAC'd like every other value. For a 32-character password that is real
protection. **For a KV version number it is not**: the candidate space is
`1..N`, about ten values, so anything that can compute the HMAC of a candidate
recovers which version was read by enumeration. Low-entropy fields do not get
confidentiality from a keyed hash; they get it from nobody being able to query
the oracle — which is why `operator-policy` denies `sys/audit-hash/file` and
CHECK 7 asserts that denial.

**(c) `data.version` is the plain number.** Then the question IS answerable
after the fact on this build: filter reads by `.request.data.version` and see
whether any landed on N-1 after the rotation.

#### What WOULD answer it, and is it available here?

- Vault **Enterprise** can be configured to log request data unhashed per audit
  device. Not available on this build without changing the audit device, which
  is a sudo-protected root action — and unhashing request data trades away the
  property that makes the log safe to keep at all.
- The real answer at scale is **not the log**. It is a per-consumer version
  record: each host reporting which version it holds, so the question is
  answered by **inventory** rather than by archaeology.
  `scripts/lib/common.sh :: become_consumer_hosts` is the one-host version of
  that idea, and §5.3 is why it does not generalise.

### 9.7 The one thing the log CAN do with a candidate value

It cannot be reversed. It CAN be **confirmed**: `sys/audit-hash/<device>`
returns the same HMAC the device would have written, so a value you already
suspect can be compared against the log.

```bash
vault write sys/audit-hash/file input=<candidate>
```

`operator-policy` **denies** that path — §8.5 — so as the operator this returns
403, which `./scripts/incident-response.sh hash-candidate <value>` detects and
explains rather than failing obscurely. Running it needs the recovery ceremony,
i.e. the same quorum that could already read every secret directly.

**Confirm the exact form on the running build first.** The device
path is the mount name without the trailing slash, so `file/` becomes `file`:

```bash
vault audit list                    # names the device        (needs sudo)
vault path-help sys/audit-hash/file
```

### 9.8 What this log cannot tell you, ever

| It cannot tell you | Why |
|---|---|
| **Content** | Every value is HMAC-SHA256 with a per-cluster salt. It proves ACCESS: this principal, this path, this instant |
| **What was done with the credential** | A credential read at 02:14 and used against PostgreSQL at 02:16 leaves one line here and nothing else. Vault sees the fetch; the blast radius is on the other side of the wire |
| **Which local user** | Every request from WSL2 arrives through the Docker bridge, so `.request.remote_address` is the bridge gateway for all of them. `.auth.display_name` and `.auth.accessor` are the real identity fields — which is why 4.3's operator is a NAMED userpass login and not a shared token |
| **Anything at all**, if `vault-logs` is deleted | `docker volume rm vault-logs`, or `: > /vault/logs/audit.log`, and every claim in this section is gone with no trace it existed. Anyone in the `docker` group can do it. threat-model row 43 |

What Vault does guarantee is the other direction: **if every audit device fails
to write, Vault stops serving requests rather than serve them unlogged.**

---

## 10. Close-out: what four weeks built, and what it is not

### 10.1 The brief, and what exists

| Week | The brief | What was built |
|---|---|---|
| 1 | Vault, KV, policies | Phase 1. File backend, 5 shares / threshold 3, KV v2, two AppRoles, audit device before the first secret |
| 2 | Terraform fetches at apply | Phase 2, **exceeded**: a dynamic PostgreSQL engine with a 1h lease and an ephemeral resource, so the password is never in state |
| 3 | Ansible from Vault, not flat files | Phase 3. Module path primary, `playbooks/lookup-variant.yml` for the lookup-plugin form, one login per play |
| 4 | One rotation with zero code change | Phase 4, **far exceeded**: two become rotations, the keypair, `db/creds`, the N-1 window, closing it against a measured consumer count, and a stranded host as a deliberate failure |
| — | *not in the brief* | Phase 4.3: a named operator identity, root revoked, and an incident-response query set |

**Five must-fail denials** across the four phases, plus **a sixth** in §8.8. Each
is measured from the denied identity's own point of view, because a denial
measured with the operator's token proves what the operator cannot do, which is
not the question.

### 10.2 Security decisions and trade-offs

These are in `README.md` as well, because the front door is where a reviewer
looks first. Short version: **one person holds all five unseal shares and
`generate-root` still works after the revocation**; **no TLS anywhere**, Vault on
`http` and Vault→Postgres on `sslmode=disable`; **`disable_mlock`**, with
`swap=0` as a compensating control that lives outside the repo; **rotating the
SSH keypair destroys and recreates the host**, so the pet-server case is never
demonstrated; **the rotation window is proven against exactly one host**, and one
you can `docker exec` into; **`secret/ssh/deploy` v1 is still readable** and the
keypair's own window is never closed; **the audit log is deletable by anyone in
the `docker` group**; **the secret scan on GitHub runs after the push**, so it
detects a leak and cannot prevent one; and **`operator-policy` can still rewrite
both machine policies**, which is detected and not prevented.

### 10.3 Ten questions a supervisor will ask

**1. Your Terraform reads a database password. Why is it not in `terraform.tfstate`?**
Because it is not a *value* Terraform holds — it is an **ephemeral resource**.
`ephemeral "vault_kv_secret_v2"` and the dynamic `database/creds/terraform` read
both live only for the duration of the walk and are never persisted.
`make tf-state` greps the real state for `password` and `private_key` and prints
nothing. The control group is `terraform/insecure-demo`, which uses a **data
source** instead and leaks into state on purpose — `make tf-insecure` shows the
password sitting in the file.

**2. So nothing sensitive reaches disk?**
No, and that is the honest answer. `terraform/tfplan` holds every non-ephemeral
input Terraform resolved, in the clear, including `vault_role_id` —
threat-model row 39, found by inspection in 4.2. State has three layers of
defence; the plan file had one until 4.3 added `make tf-plan-check` and a
pre-commit filename block. A RoleID is low-sensitivity by design, but "we did
not notice for three phases" is the real finding.

**3. Show me least privilege actually working.**
Five commands that must fail, and they fail for five different reasons.
Terraform reading the private key (403). `make tf-deny` inside Terraform (403).
Terraform reading the become password (403). **Ansible WRITING its own become
password (403)** — that one is the interesting one: read is enough to *use* a
credential, write is enough to *own* the host, so provisioning and consuming
belong to different identities. And Terraform reading the *rotated* private key,
which proves the denial survived a rotation.

**4. Your rotation. Did it actually work the first time?**
No. Running `configure-phase3.sh --rotate` for real produced a **lockout**: the
credential needed to deliver the new credential *is* the old credential, and
rotating is what took it away. KV v2 rescues it — PLAY 1 fetches v-1, PLAY 2
probes with vN, falls back to v-1 for exactly one run, installs vN and drops
sudo's timestamp cache. That window has now fired on a real lockout **twice**.
It is the single most useful thing in the repo and it exists because the first
attempt broke.

**5. How do you know the target really took the new password?**
`/etc/vault-lab-phase3.stamp`, compared against `docker inspect StartedAt`. And
that comparison is the second lesson: **`StartedAt`, not `RestartCount`.** A
daemon-level restart — Docker Desktop coming back, the container's
`restart: unless-stopped` policy firing — leaves `RestartCount` at 0 while
`StartedAt` moves. Checking `RestartCount` would have reported "no drift"
through the exact event that caused the drift. For the *keypair* it is neither:
a rotation **replaces** the container, and only the **container ID** changes on
a replacement while both timestamps move on a mere restart.

**6. You destroy the old credential version. How do you know nobody still needs it?**
By measuring, before. `make close-window` enumerates consumers from the Ansible
inventory, checks each one's `/etc/shadow` digest against Vault's, and **refuses
without `--yes`**. And here is the limitation: I cannot answer that question
*retrospectively*. A KV version is a query parameter, so `.request.path` is
identical for every version — `./scripts/incident-response.sh kv-version-probe`
measures what your build actually records. If it is absent or HMAC'd, then
"nobody read the retired credential" is a claim this lab **cannot** make after
the fact. The prospective measurement is the control precisely because the log
is not one.

**7. What happens to a host that is outside the window when it closes?**
It is **stranded**, and I broke one on purpose to show it: `make strand-demo`,
then `make ansible-run` fails, then `make strand-recover`. The recovery is
deliberately **out of band only** — `docker restart` here, the console or the
hypervisor in production. Break-glass and "automation resumes" are two different
things and collapsing them hides the lesson. That is also where this design
stops scaling: the measurement works because there is one host and I can
`docker exec` into it.

**8. Your audit log — what can it actually prove?**
Access, never content: every value is HMAC-SHA256 with a per-cluster salt. And
one of my own queries **lied**. 4.1 shipped a rotation query with no error
filter and it listed a **refused** write as a completed rotation. The fix is
`and ((.error // "") == "")` — not `(.error | not)`, because in jq an empty
string is truthy and `| not` on it drops successful records, so the naive form
fails *closed* while looking like it works. Every count is also a **lower
bound**: `audit_tail` is a tail, and the create of v1 scrolled past 4000 entries
between one day and the next. Every block now names its window.

**9. Everything ran as root for three phases. Is that not the whole point?**
Yes, and it is the gap a reviewer should find. 4.3 fixes it: a named `userpass`
operator with a 35-path, wildcard-free, `sudo`-free policy enumerated from the
scripts themselves, proven by running the entire lab as it **before** revoking
root, and `verify-phase4.sh` CHECK 8 stays red until the revocation actually
happens. Two things I will not oversell. `~/.vault-lab/init.json` is **exactly
as dangerous afterwards** — 3 of 5 shares still reconstruct root through
`generate-root`, and all five are in one file on one laptop. And the operator
can still rewrite `tf-policy`, which is two hops to root-equivalent; that is
**detected**, not prevented, and I would rather name it than hide it.

**10. What did building this actually teach you?**
That the artefact and the thing it describes drift apart, silently, and that
this is the defect class worth hunting. The first real run of 4.2 exposed
**eight** of them in my own tooling: a section claiming something "has not been
run" that had, a plan diff I had invented rather than measured, an audit block
asserting a completeness its tail could not deliver, a `make` target that could
never run, a section still written as a prediction after the event, and a
checklist that ran the gate **before** the commit — which is why a tag sat three
times on a commit no full run had ever scored. Four of those were only findable
by running it. The habit I took away is smaller than that: **assign first,
validate the value, never the exit status of a pipeline whose commands use exit
codes to mean "found nothing".** `grep -q` in a pipeline under `pipefail`
reports failure on a *successful* match. That one cost me two rounds.

### 10.4 Screenshot this — Week 4, day 5

1. `make operator-probe` — the GRANTED table and, below it, the **MUST SAY DENY**
   table with twelve `deny` rows in green. This is the whole phase in one image.
2. `make operator-audit-probe` — the `sys/audit` measurement, showing the exit
   code and the verdict. It shows a decision being *measured* rather than
   asserted.
3. `make revoke-root` (no `--yes`) — the refusal, with the "NOT LOSE" paragraph
   about `init.json` visible.
4. `make revoke-root-yes` — the revocation, and the line below it proving the
   token no longer authenticates.
5. `make verify4` CHECK 7 and CHECK 8 side by side, both PASS, with
   `policies=[default,operator-policy]` and a finite `ttl` on screen.
6. The **must-fail**: `vault audit list` with `Code: 403`, `permission denied`
   and `exit code: 2`.
7. `make incident` — query 4 (mints per minute) and query 5 (policy writes) in
   one frame, with the WINDOW caption underneath. The caption is the point.
8. `./scripts/incident-response.sh kv-version-probe` — the `.data` field and the
   three-way verdict block.
9. `make help` — the whole table, columns aligned, with the seven new targets.
10. `make verify-all` tail: **60 passed / 0 failed / 0 skipped**, sections A–I,
    section G reading `working tree clean`.

### 10.5 The four cross-phase shots that tell the whole story

These four, in this order, are the end-to-end narrative. If the report has room
for only four images, these are the four.

1. **The leak, and the fix, side by side.** `make tf-insecure` output showing a
   password in `terraform/insecure-demo/terraform.tfstate`, next to `make
   tf-state` on the real module printing `clean`. Same lab, same Vault, two
   designs, one of them wrong on purpose.
2. **All five denials in one frame.** `make verify` CHECK 3, `make verify2`
   CHECK 4, `make verify3` CHECK 2, `make verify4` CHECK 3 and CHECK 6 — five
   `403 permission denied` lines. Least privilege is not a claim about a policy
   file; it is five commands that fail.
3. **The rotation window doing its job.** The `make rotate` run where PLAY 2
   shows *"Does the CURRENT password open sudo on this host"* → `fatal ...
   ignoring`, then *"Fall back to the PREVIOUS password"* → `ok`, and the recap
   below it. A lockout, survived, with zero code changed.
4. **`policies=[root]` → `policies=[default,operator-policy]`.** An old
   `verify-all` section C screenshot next to today's, with CHECK 8 passing
   underneath. Four weeks in two lines.

### 10.6 Run this in WSL — Phase 4.3

> **This is the checklist of the first installation, in August 2026.** It
> copies files from the laptop's D: drive. They are not in this repository and
> nobody needs them: what they installed is already here. To build the lab, use
> the README or `./tools/lab.sh week4.3`.

**READ §8.7 FIRST.** Step 6 is the only thing that finds a missing capability
while root can still fix it, and steps 9 and 10 are in that order for a reason
the 4.2 checklist got backwards three times.

```bash
# -- 1. Confirm the baseline you are starting from -----------------
#   One command per paste. This terminal loses typed-ahead lines.
cd ~/vault-iac-lab
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/preflight-43.sh

# -- 2. The shared library FIRST -----------------------------------
#   install-43-files.sh refuses until common.sh carries the 4.3
#   helpers, because two of the new scripts source them.
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-common-lib.sh

# -- 3. The four NEW files -----------------------------------------
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/install-43-files.sh

# -- 4. The patch scripts, in this order ---------------------------
#   Each touches ONE file, checks its anchors, refuses to guess,
#   re-runs the relevant validation and amends the manifest. All are
#   safe to run twice.
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-bootstrap.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-configure.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-verify-phase4.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-verify-phase3.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-playbook.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-precommit.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-makefile.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-verify-all.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-threat-model.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-docs.sh
bash /mnt/d/"Trusted Secrets Pipeline"/phase4.3/patch-43-readme.sh

# -- 5. Look at what changed BEFORE you trust any of it ------------
git status --short
#   expect exactly 4 new files and 13 modified:
#     ??  scripts/configure-operator.sh
#     ??  scripts/incident-response.sh
#     ??  scripts/operator-env.sh
#     ??  vault/operator-policy.hcl
#     M   .pre-commit-config.yaml
#     M   Makefile
#     M   README.md
#     M   ansible/playbook.yml
#     M   docs/phase4-rotation.md
#     M   docs/threat-model.md
#     M   phase4-manifest.sha256
#     M   scripts/bootstrap.sh
#     M   scripts/configure.sh
#     M   scripts/lib/common.sh
#     M   scripts/verify-all.sh
#     M   scripts/verify-phase3.sh
#     M   scripts/verify-phase4.sh
#   If any OTHER file is modified, stop.

make verify-static
#   expect 25 passed for the static half - one more than 4.2, and the
#   new one is the operator-policy.hcl shape check.

# -- 6. COMMIT NOW. Before any of the identity work. ---------------
#   Not tidiness: step 8 runs `make rotate`, and CHECK 0 of
#   rotate-and-verify.sh REFUSES a dirty tree - the zero-touch claim is
#   "the tree is still clean AFTER", which proves nothing unless it was
#   clean BEFORE.
#
#   chmod -x first: the docs arrive from /mnt/d, where DrvFs reports
#   every file as 0777, so `cp` lands them 0755 on ext4 and
#   check-executables-have-shebangs rejects a Markdown file.
chmod -x docs/phase4-rotation.md docs/threat-model.md README.md vault/operator-policy.hcl
git add -A
git commit -m "Phase 4.3 - operator identity, incident response, README"

# -- 7. Create the identity. STILL AS ROOT. ------------------------
source ~/.vault-lab/env.sh
make configure-operator
#   choose a password >= 12 characters. It is never written anywhere.

make operator-audit-probe
#   the sys/audit measurement. Screenshot this.

# -- 8. PROVE IT, BEFORE ANYTHING IS REVOKED -----------------------
#   This is the step that finds a policy short by one path while root
#   can still fix it. Reading the policy file is not the test.
source ./scripts/operator-env.sh
make operator-probe
#   read the DENY column. Screenshot it.

make configure                 # step 1 takes the third audit branch
make configure2
make configure3
make rotate-plan
make rotate-keys-plan
make close-window              # measures, destroys nothing
make rotate                    # a REAL rotation, as the operator
make verify-all
#   CHECK 8 FAILS here, on purpose. Everything else must pass.
#   If anything ELSE fails, that is a missing capability: fix
#   vault/operator-policy.hcl, re-run make configure-operator with the
#   ROOT token, and repeat this step. Do NOT go on.

# -- 9. Revoke. Only now. ------------------------------------------
#   The operator CANNOT do this, and that is the design rather than a
#   gap: operator-policy denies auth/token/revoke and
#   auth/userpass/users/operator, so the identity that runs the lab
#   cannot kill the identity that created it, and a stolen operator
#   token cannot lock you out by revoking root. Revoking root is
#   root's own last act. Put it back in this shell first.
make resume                    # rewrites ~/.vault-lab/env.sh with the ROOT token
source ~/.vault-lab/env.sh
make revoke-root               # refuses; read the "NOT LOSE" paragraph
make revoke-root-yes           # irreversible for the TOKEN

#   env.sh now holds a DEAD token. Log back in before anything else.
source ./scripts/operator-env.sh
make verify4
#   CHECK 8 must PASS now. That is the forcing function satisfied.

#   And prove `make resume` survives it - this is a DAILY command:
make resume
source ./scripts/operator-env.sh

# -- 10. The must-fail, by hand ------------------------------------
#   AS THE OPERATOR. Root can always list audit devices, so running this
#   with the bootstrap token returns a table and exit code 0 - which is
#   correct, and proves nothing. Check who you are first, every time.
vault token lookup -format=json | jq -r '.data | {display_name, policies, ttl}'
vault audit list ; echo "exit code: $?"
#   expect: Code: 403 ... permission denied ... exit code: 2

# -- 11. TAG. The tree has not changed since step 6. ---------------
git status --porcelain         # must print NOTHING
git tag -f phase4.3-verified

# -- 12. THE GATE. This is the only status that counts. ------------
make verify-all
#   expect sections A-I, 60 passed, 0 failed, 0 skipped, and section G
#   reading "working tree clean" rather than "N uncommitted change(s)".
#
#   The gate runs AFTER the commit and AFTER the tag, on the tagged
#   tree, because that is the tree anyone reading the number will
#   check out. Running it before the commit can only SKIP section G's
#   clean-tree check and leaves the tag on a state no full run scored.

# -- 13. The incident-response set, for the report -----------------
make incident
./scripts/incident-response.sh kv-version-probe
make scan
```

### 10.7 What was actually validated in 4.3, and what was not

Checked before the first run, without Docker or Vault. Nothing in this document
reports output that was not either measured or labelled EXPECTED OUTPUT.

**Validated mechanically, on a reconstruction of this repo built from the Phase 3
tarball plus every 4.1 and 4.2 patch script in order (`sha256sum -c
phase4-manifest.sha256` → 0 FAILED, 48 entries):**

| What | How |
|---|---|
| Every new and patched shell file | `bash -n` and `shellcheck -x` clean |
| Every `jq` program in the two audit scripts | compiled against a synthetic audit log; the error-filter behaviour tested on records with `error: ""`, `error: null` and a real 403 |
| `vault/operator-policy.hcl` | 35 path blocks, no duplicates, no wildcard, no `sudo`, and the parser's count agrees with `grep -c '^path '` |
| CHECK 7 and CHECK 8 | run against a stubbed `vault` in four scenarios: operator + dead root (pass), root still live (**both fail** — the forcing function), `root_token` scrubbed (pass with caveat), `tf-policy` widened with `secret/*` (**caught**) |
| The APPEND POINT contract | CHECKS array asserted to be the original six **in order**, then the two new names; CHECK 3 and CHECK 6 asserted to still be third and sixth |
| `Makefile` | `make -n` on all eight new targets; `.PHONY` membership; and `make help` measured to confirm every description starts at the same column |
| `.pre-commit-config.yaml` | the regex compiled with Python's `re` and matched against 15 artefact paths that must be blocked and 12 real repo paths that must not — including `scripts/operator-env.sh`, which the `(^\|/)env\.sh$` alternative must not catch |
| `ansible/playbook.yml` | YAML parsed; `become_prev` asserted to have `ignore_errors: true`, no `failed_when`, and its `no_log` and `when` intact |
| `docs/threat-model.md` | fence-aware **and code-span-aware** table validation; row numbers unique and complete, deliberately **not** asserted sorted |
| Every patch script | applied **twice**, tree hash identical both times |

**Not validated at that point:** every `vault` command in
§8.6, §8.8 and §9.7; the `terraform show -json` shape `make tf-plan-check`
depends on; and whether `sys/audit` needs `sudo` on this build — which is why
§8.4 ships a measurement instead of a claim.

Six bugs in my own validators were caught by running them, and five are the
house rules restated: a `grep` that matched its own explanatory comment; `IFS`
tab-splitting that silently skipped 9 of 11 `jq` programs; an anchor on a line
drawn with box-drawing characters; a "no wildcards" assertion that failed on the
**correct** `tf-policy`, which legitimately carries `sys/leases/revoke/*`; a
Makefile checker that flagged `.PHONY`'s backslash continuations; and a markdown
pipe-counter that called rows **37 and 39** malformed because they contain a
literal `|` inside backticks. Fence-awareness was not enough. It needed
code-span awareness too.

---

## Closing

There is no 4.4. This is where the project stops, and it stops deliberately
rather than because the ideas ran out.

**What the four weeks produced**, measured rather than described: 52 tracked
files, 60 automated checks across sections A-I, 46 threat-model rows, six
must-fail denials each measured from the identity being denied, two become
rotations and one keypair rotation performed for real, one rotation window that
fired on an actual lockout twice, one host stranded on purpose and recovered out
of band, and one root token that no longer authenticates.

**What it is not.** A single laptop holds all five unseal shares, so
`generate-root` still reconstructs root after the revocation and the risk moved
rather than left. Nothing speaks TLS. The rotation window is proven against
exactly one host, and one that can be inspected with `docker exec` - the
uninspectable-consumer path is reasoned about in section 5.3 and never
exercised. `secret/ssh/deploy` version N-1 is still readable, because closing
the keypair's own window needs a claim about a fleet this lab does not have.
The operator identity can still rewrite both machine policies, which is
detected and not prevented. `README.md` lists all of that at the front door,
where a reviewer looks first, rather than at the end of an appendix.

**The habit worth keeping** is smaller than any of the architecture. Every
serious defect this project found - in the lab and in the tooling built to
verify the lab - had the same shape: **an artefact asserting something that was
not true of the thing it was attached to.** A section describing a run that had
not happened. A recap counting a refused write as a rotation. An audit block
claiming a completeness its tail could not deliver. A `make` target that could
never execute. A tag on a commit no full run had ever scored. A markdown
validator that called two correct rows malformed.

Four of those were only findable by running the thing. That is the argument for
the whole verification layer: not that the checks prove the lab works, but that
running them is the only way to find out which of your claims were wishes.

The five denials, and now the sixth, are the deliverables. The passing checks
are the receipts.
