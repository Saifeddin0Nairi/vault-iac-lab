# Phase 2 — Terraform, machine-to-machine

> **Goal:** Terraform authenticates to Vault with no human and no file,
> fetches a database credential that did not exist a second earlier and will
> not exist in an hour, uses it to build something real, and leaves nothing
> secret in `terraform.tfstate`.

| | |
|---|---|
| **Depends on** | Phase 1 (`docs/phase1-vault-approle.md`) — KV v2, AppRole, audit device |
| **Adds** | PostgreSQL, Vault's `database` secrets engine, three Terraform root modules |
| **Changes** | `tf-policy.hcl`, `ansible-policy.hcl`, `docker-compose.yml`, `Makefile`, `bootstrap.sh`, `teardown.sh`, `common.sh`, `.pre-commit-config.yaml`, `threat-model.md` |
| **Must-fail proof** | `make tf-deny` — Terraform is refused the private deploy key, HTTP 403 |
| **Verified on hardware** | 2026-08-22 — `make verify-all`: 46 passed, 0 failed. Four defects surfaced on first contact and were fixed; see §0 and §8 |
| **Done means** | `make verify-all` exits 0 on your machine. Nothing else counts. |
| **Checked before the first run** | Every output block below is labelled **EXPECTED OUTPUT**: it was written from the documentation, before the lab had run. Validated at that point: `shellcheck -x` on all seven scripts, `yamllint` on the compose file, HCL parse on every `.tf` and `.hcl`, no duplicate `path` blocks, and the pre-commit block filter tested against 11 must-block and 9 must-pass paths. |

---

## 0. Read this first: three corrections

**Phase 2 extends `tf-policy`. Phase 1 is not untouched.**
Six paths were added. The repo would be lying if it pretended otherwise, so both
policy files carry `PHASE 1 — unchanged` / `PHASE 2 — added` headers. Nothing was
removed and nothing CHECK 3 denies has been granted, but "Phase 1 is frozen" is
not true and the report should not say it.

**There is no `auth_login_approle` block.** The Vault provider ships
`auth_login_userpass`, `auth_login_aws`, `auth_login_cert`, `auth_login_gcp`,
`auth_login_kerberos`, `auth_login_radius`, `auth_login_oci`, `auth_login_oidc`,
`auth_login_jwt`, `auth_login_azure`, `auth_login_token_file` — and the generic,
path-based `auth_login`. AppRole goes through the generic one. The provider's
own schema shows it:

```bash
terraform -chdir=terraform providers schema -json \
  | jq -r '.provider_schemas | to_entries[] | select(.key|test("vault"))
           | .value.provider.block.block_types | keys[]' | grep auth_login
```

**The lease is NOT revoked when Terraform closes the ephemeral resource.**
HashiCorp's ephemeral-resource documentation says closing ends the lease. On
`hashicorp/vault 5.11.0` it does not: no `sys/leases/revoke` request is made, and
`vault list sys/leases/lookup/database/creds/terraform` grows by one for **every
walk**. Measured 2026-08-22: 3 leases before an apply, 5 after.

Consequence: every plan and every apply leaves a live 1-hour PostgreSQL login
behind. Run `make tf-clean-leases` afterwards, and see threat-model row 19. This
paragraph replaces an earlier version of this document that repeated the upstream
claim without testing it.

---

## 1. What Phase 2 actually builds

```
  ── credentials in ──────────────────────────────────────────────────────────
  TF_VAR_vault_role_id      RoleID    from ~/.vault-lab/approle/terraform.role_id
  TF_VAR_vault_secret_id    SecretID  response-wrapped, single-use, 10m TTL

  ── what terraform does ─────────────────────────────────────────────────────
  terraform  ──(1) auth/approle/login ─────────▶  Vault :8200
             ◀─── 60m service token ────────────

             ──(2) read database/creds/terraform ▶  Vault ──creates role──▶ Postgres
             ◀─── username + password, 1h lease ─   [ephemeral — never in state]

             ──(3) read secret/data/ssh/deploy-pub ▶ Vault
             ◀─── public key ───────────────────    [data source — IS in state, harmless]

  ── what terraform builds ───────────────────────────────────────────────────
             ──(4) CREATE SCHEMA deploy ────────▶  Postgres :5432  as the dynamic role
             ──(5) docker run PUBLIC_KEY=… ─────▶  ssh-target :2222  for Phase 3

  ── what terraform leaves behind ────────────────────────────────────────────
             ──(6) close ephemeral ─────────────▶  Vault revokes the lease
                                                   Postgres drops the role
             terraform.tfstate: schema, container, public key.  No password.
```

| File | New? | Why it exists |
|---|---|---|
| `vault/docker-compose.yml` | changed | adds the `postgres` service to the `dev` and `prod` profiles |
| `vault/postgres-init.sql` | new | `app_owner`, `appdb`, `vault_root` — idempotent, contains no passwords |
| `vault/tf-policy.hcl` | changed | +6 paths, all marked `PHASE 2 — added` |
| `vault/ansible-policy.hcl` | changed | +2 paths — the public key, shared with Terraform |
| `scripts/configure-phase2.sh` | new | everything Terraform is not allowed to do itself |
| `scripts/verify-phase2.sh` | new | five checks, the fourth must fail |
| `scripts/verify-all.sh` | new | the single gate — sections A-G across both phases |
| `scripts/tf-approle-env.sh` | new | mints one response-wrapped SecretID per terraform command |
| `scripts/lib/common.sh` | changed | Phase 2 names and helpers, `pg_env_init` |
| `scripts/bootstrap.sh` | changed | one line: generate `vault/.env` before compose runs |
| `scripts/teardown.sh` | changed | warns about the Terraform-managed container, shreds `vault/.env` and both state files |
| `terraform/` | new | the real module |
| `terraform/insecure-demo/` | new | the control group. Leaks on purpose |
| `terraform/deny-demo/` | new | the must-fail. Denied on purpose |

**Terraform does not configure Vault.** Enabling secrets engines and writing
policies needs a near-root token. A Terraform that held one would erase Phase 1's
entire argument. All administration lives in `scripts/configure-phase2.sh`, run
with the operator token; Terraform is only ever a consumer.

---

## 2. Authentication: no human, no file

```hcl
provider "vault" {
  address          = var.vault_addr
  skip_child_token = true

  auth_login {
    path = "auth/approle/login"

    parameters = {
      role_id   = var.vault_role_id
      secret_id = var.vault_secret_id
    }
  }
}
```

| Credential | Where it may live | Why |
|---|---|---|
| **RoleID** | `terraform.tfvars`, or `TF_VAR_vault_role_id` | An identifier, not an authenticator. Knowing it gets you nothing. |
| **SecretID** | `TF_VAR_vault_secret_id` and nowhere else | This is the credential. `ephemeral = true` on the variable makes Terraform structurally unable to persist it. |

`scripts/tf-approle-env.sh` mints it response-wrapped, so the SecretID is never
returned to the shell in the clear — what comes back is a single-use wrapping
token exchanged for it exactly once. If the unwrap fails, someone else got there
first, and that is a *detected* interception rather than a silent one.

```bash
source ./scripts/tf-approle-env.sh    # SOURCE it. Executing it exports into a dead subshell.
```

> **One SecretID, one terraform command.** Phase 1 set `secret_id_num_uses=1`.
> `terraform plan` then `terraform apply` is two logins; the second fails. That
> is the property working, not a bug — so every `make tf-*` target re-sources the
> helper. Do not "fix" it by setting `secret_id_num_uses=0`.

### `skip_child_token = true` — why the extra grant is refused

By default the provider immediately calls `auth/token/create` to wrap the login
token in a *limited child token*. `tf-policy` does not grant that path, so
without this line every plan dies with:

```
Error: failed to create limited child token: Error making API request.
Code: 403. Errors:
  * 1 error occurred:
      * permission denied
```

The internet's answer is to grant `auth/token/create`. Don't. A role that can
mint tokens carrying its own policies can outlive its own revocation. The
AppRole token already expires in 60 minutes, which is a smaller blast radius
than the child token was buying.

---

## 3. The policy, extended

`vault policy read tf-policy` after `make configure2`:

| Path | Capability | Phase | Why |
|---|---|---|---|
| `secret/data/db/creds` | read | 1 | kept: the control group leaks it, Phase 4 rotates it |
| `secret/metadata/db/creds` | read | 1 | rotation detection without reading the value |
| `auth/token/{lookup,renew,revoke}-self` | — | 1 | self-sufficient if `default` is ever detached |
| `database/creds/terraform` | **read** | **2** | mints a 1h PostgreSQL login. A read with a side effect |
| `secret/data/ssh/deploy-pub` | **read** | **2** | the public half, and only the public half |
| `secret/metadata/ssh/deploy-pub` | **read** | **2** | version metadata for Phase 4 |
| `sys/leases/renew` | **update** | **2** | ephemeral resource renewal |
| `sys/leases/revoke`, `sys/leases/revoke/*` | **update** | **2** | ephemeral resource close |

Both revoke spellings are granted because the Vault Go API has two — `Revoke()`
PUTs `sys/leases/revoke` with the id in the body, `RevokeWithOptions()` PUTs
`sys/leases/revoke/<id>` — and which one a given provider build calls is an
implementation detail. The capability is identical either way. Without them the
apply *succeeds* and leaves an orphaned 1-hour database login behind: a silent
failure, which is the worst kind.

Still absent, deliberately: `auth/token/create`, `secret/data/ssh/deploy`, and
`list` on anything (enumeration is reconnaissance).

> **Tokens minted before `make configure2` still carry the old policy.** Vault
> attaches policies at issue time. Mint a fresh one before testing anything.

---

## 4. Why a public key lives in Vault

The obvious objection: a public key is published to the world by definition, so
storing it in a secret manager is cargo-culting.

It is not, and the reason is Phase 4.

| | `secret/ssh/deploy` | `secret/ssh/deploy-pub` |
|---|---|---|
| Holds | `private_key` (and the public key, from Phase 1) | `public_key` only |
| `tf-policy` | **denied** | read |
| `ansible-policy` | read | read |
| Used by | Ansible, to authenticate | Terraform, to build the host that accepts it |

Vault is not protecting the public key's **confidentiality**. It is providing a
single source of truth for the key **pair**, and *that* is a security property:

- **Integrity and provenance.** Terraform installs the public key that matches
  the private key Ansible holds, because both read the same Vault object. No
  copy-paste, no `authorized_keys` in git, no drift between what the host trusts
  and what the deployer possesses.
- **Rotation with zero code changes.** In Phase 4 one write to Vault changes both
  halves. Terraform's next apply reinstalls the new public key; Ansible's next
  run authenticates with the new private key. Neither repository is touched.
  A public key sitting in a `.tf` file would make that a pull request.
- **Least privilege stays intact.** Terraform gets exactly the half that is safe
  for it to hold. Splitting the pair across two paths is what lets Terraform
  satisfy the "SSH keys" half of the Week 2 brief without ever being trusted
  with the private key — and `make tf-deny` proves that trust boundary is real.

`configure-phase2.sh` derives `deploy-pub` from `deploy` and re-checks the match
on every run, so a rotation that touches only one path is repaired rather than
silently tolerated. `verify-phase2.sh` CHECK 2 and CHECK 3 assert both roles read
the same fingerprint.

---

## 5. `terraform.tfstate` — the part everyone gets wrong

### 5.1 Prove it, don't assume it

`terraform/insecure-demo/` is the control group. It does what most tutorials do:
reads a secret with a data source.

```bash
make tf-insecure
```

**EXPECTED OUTPUT** (redacted here; on your machine the value is not redacted):

```
data.vault_kv_secret_v2.db: Reading...
data.vault_kv_secret_v2.db: Read complete after 0s [id=secret/data/db/creds]
terraform_data.state_anchor: Creating...
terraform_data.state_anchor: Creation complete after 0s [id=...]

Apply complete! Resources: 1 added, 0 changed, 0 destroyed.

── the password Terraform just wrote to disk, key names only ──
"password": <redacted, but it is right there>
```

Look at the raw file yourself — this is the screenshot that makes the point:

```bash
jq '.resources[] | select(.type=="vault_kv_secret_v2") | .instances[].attributes.data' \
  terraform/insecure-demo/terraform.tfstate
```

Then destroy the evidence, because that file now contains a live credential:

```bash
make tf-insecure-clean
```

### 5.2 Why the usual answers do not work

| "Fix" | What it actually does | Verdict |
|---|---|---|
| Use a `data` source instead of a `resource` | Nothing. Data source results are persisted in state exactly like resource attributes | ❌ |
| Mark it `sensitive = true` | Redacts **CLI output**. State is plain JSON and Terraform must read back what it wrote | ❌ |
| `terraform state rm` afterwards | Removes it from the current state. It stays in `terraform.tfstate.backup` and in every prior version your backend kept | ❌ |
| Add `terraform.tfstate` to `.gitignore` | Stops it reaching GitHub. Does not stop it sitting on the runner, in the CI cache, or in a laptop backup | ⚠️ necessary, not sufficient |

The framing that matters: **state is an output of Terraform, not a store you
control.** Anything Terraform must be able to read back, it writes down.

### 5.3 The three real mitigations, ranked

| # | Mitigation | Terraform | What it changes | Residual risk |
|---|---|---|---|---|
| **1** | **Ephemeral resources** (`ephemeral "…"`) and **write-only arguments** (`*_wo`) | 1.10 / 1.11 | The value is **never written** to state or to a plan file. Structural, not procedural | The value still crosses the wire and lives in provider memory; `TF_LOG=DEBUG` still captures it |
| 2 | Encrypted remote backend (S3+SSE-KMS, HCP Terraform, …) | any | The secret is still in state, but the file is encrypted at rest and access-logged | Anyone who can run `terraform show` or read the backend decrypts it. Protects the file, not the value |
| 3 | Short-TTL dynamic secrets | any | The secret still lands in state, but expires on its own. Turns a permanent leak into a 1-hour one | Non-zero window, and the state file keeps a plausible-looking credential forever |

**Implemented: #1, with #3 underneath it.** #2 is deliberately not implemented —
this lab has no cloud backend, and encrypting a file that should not contain the
secret in the first place is treating the symptom.

```hcl
ephemeral "vault_database_secret" "app" {
  mount = var.vault_db_mount
  name  = var.vault_db_role
}

provider "postgresql" {
  username = ephemeral.vault_database_secret.app.username
  password = ephemeral.vault_database_secret.app.password
  # ...
}
```

Ephemeral values may only be referenced where Terraform can guarantee they are
not persisted: provider configuration, `provisioner`/`connection` blocks,
write-only arguments, and other ephemeral variables, locals and outputs.
Referencing one in an ordinary resource argument is a hard error — which is the
guardrail doing its job, not an inconvenience to route around.

For completeness, mitigation #1's other half — a write-only argument, which is
how you *send* a secret into a resource without persisting it:

```hcl
resource "vault_database_secret_backend_connection" "postgres" {
  backend = "database"
  name    = "pg-appdb"

  postgresql {
    connection_url      = "postgresql://{{username}}:{{password}}@postgres:5432/appdb"
    username            = "vault_root"
    password_wo         = var.pg_root_password   # never stored
    password_wo_version = 1                      # bump this to trigger an update
  }
}
```

This module does not use it, because nothing here writes a secret *into* a
resource — but `password_wo_version` is worth understanding: since the value is
not in state, Terraform cannot diff it, so you bump the version integer to tell
it something changed.

### 5.4 The result

After `make tf-apply`:

```bash
make tf-state
```

**EXPECTED OUTPUT**

```
clean — no password or private_key in terraform/terraform.tfstate
```

The only Vault value still reaching state is `ssh/deploy-pub` — a public key,
by construction. That is the whole design: least privilege is not only about
what gets denied, it is about arranging the system so the leak you cannot
prevent is a leak that does not matter.

---

## 6. Dynamic credentials and the lease

`configure-phase2.sh` wires Vault to PostgreSQL and creates the role:

| Setting | Value | Why |
|---|---|---|
| mount | `database/` | default path |
| connection | `pg-appdb` | `verify_connection=true`, so Vault proves it can log in before saving |
| root user | `vault_root` | `CREATEROLE`, **not** `SUPERUSER` |
| `password_authentication` | `scram-sha-256` | Vault sends a SCRAM verifier, not the plaintext, for root rotation and role creation |
| role | `terraform` | `default_ttl=1h`, `max_ttl=24h` |
| creation | `CREATE ROLE "{{name}}" … VALID UNTIL '{{expiration}}' IN ROLE "app_owner"` | inherits `CONNECT` and `CREATE` on `appdb`; can create objects owned by `app_owner` |
| revocation | `REASSIGN OWNED BY` → `DROP OWNED BY` → `DROP ROLE` | the default would `DROP ROLE` and fail the moment the role owns anything, leaving a live login behind |

Immediately after configuring the connection, `configure-phase2.sh` runs:

```bash
vault write -force database/rotate-root/pg-appdb
```

The bootstrap password is dead from that moment and **only Vault** knows
`vault_root`'s password. The consequence is real and you should say it out loud
in the report: destroy Vault's storage without destroying the PostgreSQL volume
and `vault_root` becomes unmanageable. Tear both down together, or re-run
`./scripts/configure-phase2.sh --reconfigure-db`.

### The lease, proven

```bash
vault list sys/leases/lookup/database/creds/terraform
```

**EXPECTED OUTPUT**

```
Keys
----
h7kQ2mVx9ZbNc4Tf1RwLpAsD
```

```bash
vault lease lookup database/creds/terraform/h7kQ2mVx9ZbNc4Tf1RwLpAsD
```

**EXPECTED OUTPUT**

```
Key             Value
---             -----
expire_time     2026-08-22T15:31:07.114293Z
id              database/creds/terraform/h7kQ2mVx9ZbNc4Tf1RwLpAsD
issue_time      2026-08-22T14:31:07.114291Z
last_renewal    <nil>
renewable       true
ttl             3599
```

`verify-phase2.sh` CHECK 1 runs both of these against a credential it mints
itself, then confirms the same role exists in `pg_roles` with the expiry Vault
set, then logs into PostgreSQL with it, then revokes it.

**Listing leases needs `list` on `sys/leases/lookup/…`, which `tf-policy` does
not grant and never will.** Lease inventory is an operator capability. Run these
with the token from `~/.vault-lab/env.sh`, not with an AppRole token.

### What actually happens to the lease after an apply

Terraform's ephemeral lifecycle is open → renew → close. The provider closes the
resource — `Closing... Closing complete` appears in every run — but it does
**not** revoke the Vault lease. The credential outlives the Terraform process and
dies only when its 1-hour TTL expires.

```bash
make tf-leases          # how many are still live
make tf-clean-leases    # revoke them all, then count leftover database logins
```

Two witnesses survive the run:

```bash
cd vault && docker compose --profile prod exec -T vault \
  sh -c 'tail -n 400 /vault/logs/audit.log' \
  | jq -c 'select(.type=="response" and (.request.path|test("^database/creds/|^sys/leases/revoke")))
           | {time, path: .request.path, lease: .response.lease_id, ttl: .response.lease_duration}'
```

**EXPECTED OUTPUT**

```
{"time":"2026-08-22T14:31:07Z","path":"database/creds/terraform","lease":"database/creds/terraform/h7kQ...","ttl":3600}
{"time":"2026-08-22T14:31:19Z","path":"sys/leases/revoke","lease":null,"ttl":null}
```

and PostgreSQL's own log, which neither Vault nor Terraform can forge:

```bash
cd vault && docker compose --profile prod logs --tail=200 postgres | grep v-approle
```

**EXPECTED OUTPUT**

```
vault-lab-postgres  | 2026-08-22 14:31:08.442 UTC [61] LOG:  connection authorized: user=v-approle-terraform-1755874268-Kq3 database=appdb
vault-lab-postgres  | 2026-08-22 14:31:09.887 UTC [61] LOG:  disconnection: session time: 0:00:01.445 user=v-approle-terraform-1755874268-Kq3 database=appdb
```

A username that exists in no file, in no state, and no longer exists in the
database — but did the work.

---

## 7. Verification

```bash
make verify-all      # the whole lab, both phases, one exit code
make verify-static   # file-level checks only — no Docker, no Vault
```

`verify-all.sh` is the gate: toolchain versions, file integrity, CRLF, shellcheck,
policy duplicates, `terraform fmt`/`validate`, Vault seal state, keypair drift
between `ssh/deploy` and `ssh/deploy-pub`, the database role's `default_ttl`, the
LIVE policy in Vault rather than the file on disk, then it delegates to
`verify-phase1.sh` and `verify-phase2.sh`, and finishes on git hygiene. Exit 0 is
the only thing that means "done".

`./scripts/verify-phase2.sh` on its own — five checks, exits non-zero unless all
five behave as specified.

| Check | Assertion | Expected |
|---|---|---|
| 1 | terraform mints `database/creds/terraform` | lease exists, `ttl≈3600`, role present in `pg_roles`, credential logs in |
| 2 | terraform reads `secret/data/ssh/deploy-pub` | allowed, key parses, fingerprint printed |
| 3 | ansible reads `secret/data/ssh/deploy-pub` | allowed, **same fingerprint** |
| **4** | **terraform reads `secret/data/ssh/deploy`** | **403 permission denied** |
| 5 | `terraform/terraform.tfstate` has no `password`/`private_key`; `insecure-demo`'s does | contrast, both directions |

### The command that MUST fail

```bash
make tf-deny
```

which is:

```bash
source ./scripts/tf-approle-env.sh
terraform -chdir=terraform/deny-demo plan -input=false
```

**EXPECTED OUTPUT — this must be an error, and the exit code must be non-zero**

```
data.vault_kv_secret_v2.private_key: Reading...

Error: error reading secret "secret/data/ssh/deploy" from Vault: Error making API request.

URL: GET http://127.0.0.1:8200/v1/secret/data/ssh/deploy
Code: 403. Errors:

* 1 error occurred:
	* permission denied

  with data.vault_kv_secret_v2.private_key,
  on main.tf line 70, in data "vault_kv_secret_v2" "private_key":
  70: data "vault_kv_secret_v2" "private_key" {

PASS — plan denied with 403, as designed.
```

> **Honesty note.** The wrapper wording (`error reading secret … from Vault:`)
> and the line numbers come from the provider and can shift between versions.
> The three parts that are load-bearing and will not change are
> **`Code: 403`**, **`permission denied`**, and a **non-zero exit code**. If you
> get a 403 with different prose around it, that is still a pass.

The same denial through the CLI is exactly known, because Phase 1 produced it on
this machine:

```
Error reading secret/data/ssh/deploy: Error making API request.

URL: GET http://127.0.0.1:8200/v1/secret/data/ssh/deploy
Code: 403. Errors:

* 1 error occurred:
	* permission denied
```

**If `make tf-deny` ever passes the plan, stop everything.** That means
`tf-policy` grants the private key and Phase 1's central claim is false:

```bash
vault policy read tf-policy | grep -A2 'ssh/deploy'   # must show deploy-pub only
vault read auth/approle/role/terraform                # token_policies must be [tf-policy]
```

### Corroboration, non-destructively

`verify-phase2.sh` also prints each token's own view of its capabilities. This
is the same fact obtained without triggering a denial, which is what you want in
a report where a screenshot full of red text needs a caption:

**EXPECTED OUTPUT**

```
    tf  -> database/creds/terraform         : read
    tf  -> secret/data/ssh/deploy-pub       : read
    tf  -> secret/data/ssh/deploy           : deny
    ans -> secret/data/ssh/deploy-pub       : read
    ans -> database/creds/terraform         : deny
```

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `failed to create limited child token: … Code: 403 … permission denied` | The Vault provider wraps its login token in a child token by default; `tf-policy` does not grant `auth/token/create` | Keep `skip_child_token = true` in the `provider "vault"` block. **Do not** grant `auth/token/create` — that hands the role the ability to mint tokens carrying its own policies |
| `Code: 400 ... invalid role or secret ID` during `terraform apply` | **The unit is one walk, not one command.** A bare `terraform apply` runs a plan walk AND an apply walk; the ephemeral resource configures its own Vault client on each, so one apply needs TWO logins and `secret_id_num_uses=1` burns after the first | Use the plan-file workflow: `make tf-plan` then `make tf-apply`. Applying a saved plan skips the plan walk — one walk, one login. Never "fix" this with `secret_id_num_uses=0` |
| `failed to validate SecretID: failed to find secondary index for role_id` | Same root cause, seen when you source the helper once and run two commands | Re-source before every terraform invocation. The `make tf-*` targets already do |
| `Warning: Deprecated Resource ... use new Ephemeral KVV2 Secret resource` | Provider 5.11 deprecated the KV v2 **data source** in favour of the ephemeral one | **Ignore it deliberately.** Ephemeral values are illegal in ordinary resource arguments, so `PUBLIC_KEY` in `docker_container.env` would not compile, and `docker_container` has no write-only argument for `env`. The deprecated path is correct for a value that must reach a managed resource — and this one is a public key, so state persistence is harmless by design |
| Revocation fails forever: `permission denied to reassign objects (SQLSTATE 42501)` | `REASSIGN OWNED`/`DROP OWNED` require **membership**; a CREATEROLE role only gets **ADMIN OPTION** on the roles it creates, and ADMIN OPTION is not membership | `revocation_statements` must be `DROP ROLE IF EXISTS "{{name}}";` alone. Fixed in `configure-phase2.sh` — if you see this, your Vault role is stale: re-run `./scripts/configure-phase2.sh` |
| `Error: Invalid value for variable … vault_secret_id is required` | The helper was executed instead of sourced, so the exports landed in a subshell that then exited | `source ./scripts/tf-approle-env.sh` — the leading `source` (or `.`) is the whole point. The script refuses to run as a subprocess and tells you so |
| `must have admin option on role "app_owner"` in the Vault error when reading `database/creds/terraform` | `vault_root` has `CREATEROLE` but was not granted `app_owner` with `ADMIN OPTION`. PostgreSQL 16 tightened `CREATEROLE`: it can only grant roles it holds admin on | Re-run `./scripts/configure-phase2.sh` — `postgres-init.sql` issues `GRANT app_owner TO vault_root WITH ADMIN OPTION` and is idempotent |
| `connection refused` / `dial tcp 127.0.0.1:15432` from the `postgresql` provider | Postgres is not running, or `postgres_port` does not match the compose publish | `cd vault && docker compose --profile prod ps postgres`, then check `POSTGRES_HOST_PORT` in `vault/.env` against `var.postgres_port`. Terraform reaches it at `127.0.0.1:15432`; Vault reaches the same container at `postgres:5432` — two addresses, both correct |
| `error validating connection info: … password authentication failed for user "vault_root"` after a `down -v` on Vault only | `database/rotate-root` means the password lives solely in Vault's storage. Destroying that storage orphaned the PostgreSQL role | `./scripts/configure-phase2.sh --reconfigure-db` sets a fresh password over the local socket and re-rotates. Or tear both volumes down together |
| `Ephemeral resources cannot be referenced here` / `Invalid use of ephemeral value` | An ephemeral value was used in an ordinary resource argument | That is the guardrail, not a bug. Ephemeral values are legal only in provider config, `provisioner`/`connection` blocks, write-only (`*_wo`) arguments, and other ephemeral variables/locals/outputs |
| `permission denied` on `sys/leases/revoke` in the audit log, apply otherwise green | The lease was never revoked; an orphaned 1h database login is now sitting there | Confirm both revoke paths are in `tf-policy`, re-run `make configure2`, and clean up: `vault lease revoke -prefix database/creds/terraform` |
| `docker compose` fails: `POSTGRES_PASSWORD: missing` | `vault/.env` has not been generated | `make vault/.env`, or just `./scripts/configure-phase2.sh` |
| `database files are incompatible with server` in the postgres log | The named volume was created by a different PostgreSQL major version | `cd vault && docker compose --profile prod down -v` — this destroys Vault's data too, so re-run `make bootstrap && make configure && make configure2` |
| `terraform_validate` pre-commit hook fails with `Missing required provider` | The hook runs `terraform validate`, which needs a populated `.terraform/` | `make tf-init` once, then commit. The provider lock files (`.terraform.lock.hcl`) **should** be committed — they are deliberately not gitignored |

---

## 9. Screenshot this

For the internship report, in this order. Each one answers a question an
assessor will actually ask.

1. **`vault policy read tf-policy`** — the extended policy, with `database/creds/terraform` and `ssh/deploy-pub` visible and `ssh/deploy` absent. *Caption: least privilege, in writing.*
2. **`make tf-insecure` output plus `jq` on `terraform/insecure-demo/terraform.tfstate`** — the password in cleartext. *Caption: what every tutorial produces.*
3. **`make tf-apply` completing**, then **`make tf-state`** printing `clean`. *Caption: same secret manager, same Terraform, no secret in state.*
4. **`vault list sys/leases/lookup/database/creds/terraform`** and **`vault lease lookup …`** showing `ttl 3599`. *Caption: a credential with a one-hour expiry Vault enforces on its own.*
5. **`psql` output of `\dn+` in `appdb`** showing the `deploy` schema owned by `app_owner`. *Caption: built by a credential that no longer exists.*
6. **`docker compose logs postgres | grep v-approle`** — `connection authorized: user=v-approle-terraform-…`. *Caption: the database's own witness, independent of Vault and Terraform.*
7. **`make tf-deny`** — the full 403 block and the `PASS` line. *Caption: the must-fail. Terraform cannot read Ansible's private key.*
8. **`./scripts/verify-phase2.sh`** end to end — five checks, the capabilities table, the audit-log lines. *Caption: the whole phase, reproducible in one command.*
9. **`docker exec vault-lab-ssh-target cat /config/.ssh/authorized_keys`** next to **`vault kv get -field=public_key secret/ssh/deploy-pub`** — byte-identical. *Caption: Vault is the single source of truth for the key pair.*
10. **`git status` clean** after all of the above, and **`make scan`** (gitleaks) finding nothing. *Caption: nothing secret ever entered the repository.*

---

## 10. Lab vs production — where this would not survive

| This lab | Production |
|---|---|
| SecretID minted by a human-held operator token and exported into a shell | A trusted broker (CI runner identity, Vault Agent, `vault-k8s`) delivers a response-wrapped SecretID to the workload. Better: drop AppRole entirely for a workload identity method — `kubernetes`, `jwt`/OIDC, `aws` — where there is no static credential to deliver at all |
| `TF_VAR_vault_secret_id` in the process environment | Vault Agent writes a token to a `tmpfs` sink; Terraform reads it via `auth_login_token_file` and it never appears in the environment |
| Local state file on a laptop | Encrypted remote backend with locking, versioning and access logs — mitigation #2 *on top of* #1, not instead of it |
| `sslmode=disable` to PostgreSQL, `tls_disable` on Vault | TLS everywhere with a pinned CA. Both listeners here are bound to `127.0.0.1` precisely because they are naked |
| `vault_root` is `CREATEROLE` on a lab database | Same principle, but scoped per-application and per-environment, with a separate connection and separate `allowed_roles` for each |
| Images fixed by tag | Pinned by digest, with a renovation bot proposing bumps |
| One human holds all five unseal shares | Auto-unseal against KMS/HSM; recovery shares split across five people who never assemble them |
| `default_ttl = 1h` chosen to be demo-visible | Chosen from how long the longest legitimate operation takes, usually far shorter. A 1h TTL on a 90-second apply is 58 minutes of unnecessary exposure |

---

## 11. Run this in WSL

Assumes Phase 1 is already green (`make verify` passes). Stop at the first
step that does not behave as described.

```bash
cd ~/vault-iac-lab
```

1. **Check your Terraform.** `terraform version` — must be **1.11 or newer**.
   If it is older or missing, install it from the HashiCorp apt repo that
   `./scripts/00-install-prereqs.sh` already configured:
   `sudo apt-get update && sudo apt-get install -y terraform`

2. **Authenticate as the operator.**
   `source ~/.vault-lab/env.sh` then `vault status` — must show `Sealed  false`.

3. **Bring up PostgreSQL and wire the database engine.**
   `make configure2`
   Expect `[+] rotate-root done` and `[+] role terraform -> pg-appdb  default_ttl=1h`.
   This also generates `vault/.env` and writes `secret/ssh/deploy-pub`.

4. **Point Terraform at your RoleID.**
   ```bash
   printf 'vault_role_id = "%s"\n' \
     "$(cat ~/.vault-lab/approle/terraform.role_id)" \
     > terraform/terraform.tfvars
   ```
   Confirm git ignores it: `git check-ignore -v terraform/terraform.tfvars`

5. **Initialise all three root modules.**
   `make tf-init`
   Then commit the lock files — they are deliberately not gitignored:
   ```bash
   git add terraform/.terraform.lock.hcl \
           terraform/insecure-demo/.terraform.lock.hcl \
           terraform/deny-demo/.terraform.lock.hcl
   ```

6. **See the leak first.** The control group, so you know what you are fixing.
   `make tf-insecure`
   Then look at the raw file:
   `jq '.resources[] | select(.type=="vault_kv_secret_v2") | .instances[].attributes.data' terraform/insecure-demo/terraform.tfstate`

7. **Destroy the evidence.** That file holds a live password.
   `make tf-insecure-clean`

8. **Plan the real module.**
   `make tf-plan`
   Expect 3 to add (`postgresql_schema`, `docker_image`, `docker_container`) and
   no error about child tokens. Writes `terraform/tfplan`.

9. **Apply the saved plan.**
   `make tf-apply`
   A bare `terraform apply` fails here — two walks, two logins, and the SecretID
   is single-use. Then drain what the provider leaves behind:
   `make tf-clean-leases`

10. **Prove the state is clean.**
    `make tf-state` — must print `clean`.

11. **Prove the credential was real.**
    ```bash
    cd vault && docker compose --profile prod logs --tail=200 postgres | grep v-approle; cd ..
    make psql   # then: \dn+     and    \q
    ```

12. **Prove the lease is a lease.**
    ```bash
    vault read -field=lease_id database/creds/terraform
    vault list sys/leases/lookup/database/creds/terraform
    ```
    (Then `vault lease revoke -prefix database/creds/terraform` to clean up.)

13. **Run the must-fail.**
    `make tf-deny` — must print the 403 block and then `PASS`.

14. **Run the whole verification, both phases.**
    `make verify-all`
    This is the finish line. Exit 0 or it is not done: `echo $?`

15. **Prove nothing secret entered git.**
    `git status` then `make scan`

**Stop here.** Do not start Phase 3 until steps 13 and 14 both pass on your own
machine. If any step behaves differently from this document, write down what
actually happened — including the exact error text — rather than working around it.
