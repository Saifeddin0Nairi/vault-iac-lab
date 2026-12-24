# Phase 4: Zero-Touch Credential Rotation

> **Scope: Phases 4.1 and 4.2.** Sections 0-3 are **4.1** - the rotation model,
> the order, and the become password. Sections 4-7 are **4.2** - the SSH
> keypair, closing the rotation window, and the provider deprecation. The
> operator identity, incident response and the README rewrite are **4.3**, and
> they append to this file by patch. See
> [Continued in 4.3](#continued-in-43) at the end.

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
`~> 5.9`, so nothing breaks on its own — a `terraform init -upgrade` past the
next major is what would break it, and it would break at `init`/`validate`, not
silently at apply.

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
git log --oneline -1                # expect 4c8015e, tag phase4.1-verified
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

## Continued in 4.3

Not in this document, and deliberately not stubbed:

- **The operator identity.** Everything in Phases 1-4 that writes a policy, an
  AppRole or a secret runs with the initial **root token**, which
  `docs/threat-model.md` row 1 records as total compromise of every secret this
  Vault will ever hold. 4.3 replaces it with a named, scoped operator identity
  and revokes root — and the interesting half is finding out which of these
  scripts stop working when it does.
- **Incident response.** The audit-log `jq` queries that answer *what did this
  identity touch, and when*, built on the two queries `verify-phase4.sh`
  already prints and on the SIEM rules Phases 1–4 have been accumulating.
- **The README rewrite**, so the front door describes the finished lab instead
  of Phase 1.

What 4.2 finished, and what it left standing on purpose:

- `scripts/rotate-and-verify.sh --keys` implements the six-step sequence 4.1's
  refusal used to print. The refusal is **gone**, not bypassed.
- `--close-window` measures every consumer and refuses without `--yes`. The
  become password's window can now be closed, and `verify-phase4.sh` CHECK 5
  reports whether it should be.
- **`secret/ssh/deploy` version N-1 is not destroyed by anything in 4.2** —
  `docs/threat-model.md` row 36. The keypair has a version history of its own
  and nothing here closes it. The command shape is the same as §5.1 with a
  different path, and it is deliberately not automated: the measurement that
  would justify it — *no host anywhere still trusts the old public key* — is a
  claim about a fleet this lab does not have.
- `terraform/insecure-demo` still leaks on purpose, and §6.2 explains why the
  deprecation warning on it is being left alone rather than suppressed.
