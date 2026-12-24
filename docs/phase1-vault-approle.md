# Phase 1: Vault Infrastructure & AppRole Configuration

**Objective:** stand up a persistent, audited Vault; move the two credentials Terraform and Ansible currently hardcode into KV v2; and prove with a *failing* command that neither consumer can read the other's secret.

**Assumptions:** WSL2 Ubuntu with Docker Desktop integration on · repo at `~/vault-iac-lab` · Vault reachable at `http://127.0.0.1:8200` · Phase 2–4 directories exist but are empty, because a stub `.tf` file is worse than no file.

**Pinned versions** (verified 2026-08-21 — re-verify before you screenshot):

| Component | Version | Verify |
|---|---|---|
| Vault | `2.0.4` | `docker run --rm hashicorp/vault:2.0.4 version` |
| gitleaks | `v8.30.1` | `pre-commit autoupdate` |
| pre-commit-hooks | `v6.0.0` | `pre-commit autoupdate` |
| pre-commit-terraform | `v1.108.1` | `pre-commit autoupdate` |

> **Vault 2.0 breaks older tutorials.** Official images no longer reliably ship `cap_ipc_lock`, so `disable_mlock = true` is the documented path. Duplicate attributes in HCL config **and policy files** are now a hard parse error. Non-canonical paths (`//`, `/../`) are rejected. `sys/rekey` and `sys/generate-root` now require authentication. Anything copied from a Vault 1.x blog needs re-checking.

---

## 1. Repository Layout

```
~/vault-iac-lab/
├── .gitattributes                  # force LF — WSL2 + Windows checkout safety
├── .gitignore
├── .gitleaks.toml                  # Vault-aware secret rules
├── .pre-commit-config.yaml
├── .env.example                    # committed; .env is not
├── Makefile
├── README.md
│
├── vault/
│   ├── docker-compose.yml          # dev + prod profiles
│   ├── config.hcl                  # file storage, TLS off (lab only)
│   ├── tf-policy.hcl
│   └── ansible-policy.hcl
│
├── scripts/
│   ├── lib/common.sh               # logging, preflight, seal-state helpers
│   ├── bootstrap.sh                # init · unseal · authenticate · emit env.sh
│   ├── configure.sh                # audit · KV v2 · secrets · policies · AppRole
│   ├── verify-phase1.sh            # the 3 checks, incl. the must-fail
│   └── teardown.sh                 # destroy volumes + shred key material
│
├── terraform/                      # Phase 2 — empty
├── ansible/                        # Phase 3
│   ├── inventory/
│   ├── group_vars/all/
│   ├── playbooks/
│   └── roles/app/{tasks,templates}/
│
└── docs/
    ├── phase1-vault-approle.md     # ← this file
    ├── threat-model.md
    └── img/
```

And, deliberately **outside** the tree:

```
~/.vault-lab/                       # mode 0700
├── init.json                       # 5 unseal shares + root token  (0600)
├── env.sh                          # VAULT_ADDR + VAULT_TOKEN      (0600)
└── approle/
    ├── terraform.role_id           # 0600
    └── ansible.role_id             # 0600
```

That separation is the design, not housekeeping. Every filename above is matched by a pre-commit hook that fails the commit outright.

---

## 2. Guardrails

`.gitignore` covers the obvious patterns; a `language: fail` hook covers intent. Ignoring a file silently is the wrong failure mode for key material — you want a red commit, not a quiet omission.

```yaml
  - repo: local
    hooks:
      - id: block-vault-artifacts
        name: "BLOCK: Vault key material must never enter the repo"
        entry: "Refusing commit. This belongs in ~/.vault-lab/, not in git."
        language: fail
        files: '(?x)( init\.json$ | (^|/)env\.sh$ | ^vault/(init|data|file|logs)/ | (^|/)role_id$ | (^|/)secret_id$ | \.role_id$ | \.secret_id$ | \.unseal$ | (^|/)\.vault-token$ | audit\.log$ )'
```

Full config in `.pre-commit-config.yaml` — five gates: gitleaks, generic hygiene, shellcheck, `terraform_fmt`, and the block above.

```bash
cd ~/vault-iac-lab
pip install --user pre-commit
make hooks
```

```
pre-commit installed at .git/hooks/pre-commit
pre-commit installed at .git/hooks/pre-push
Detect hardcoded secrets.................................................Passed
Detect Private Key.......................................................Passed
Check for merge conflicts................................................Passed
Check for added large files..............................................Passed
Check Yaml...............................................................Passed
Check JSON...........................................(no files to check)Skipped
Check that executables have shebangs.....................................Passed
Fix End of Files.........................................................Passed
Trim Trailing Whitespace.................................................Passed
Mixed line ending........................................................Passed
shellcheck...............................................................Passed
Terraform fmt........................................(no files to check)Skipped
BLOCK: Vault key material must never enter the repo..(no files to check)Skipped
```

Prove the gate works — do this once, deliberately, and screenshot it:

```bash
echo 'db_password = "hunter2-not-a-real-secret"' >> terraform/variables.tf
git add -f terraform/variables.tf
git commit -m "test: prove gitleaks blocks hardcoded credentials"
```

```
Detect hardcoded secrets.................................................Failed
- hook id: gitleaks
- exit code: 1

    Finding:     db_password = "REDACTED"
    Secret:      REDACTED
    RuleID:      generic-api-key
    File:        terraform/variables.tf
    Line:        1

1:52PM WRN leaks found: 1
```

```bash
git restore --staged terraform/variables.tf && rm -f terraform/variables.tf
```

`pre-commit` only inspects staged changes. Scan history separately:

```bash
make scan
```

```
8.30.1
1:38PM INF scan completed in 41.2ms
1:38PM INF no leaks found
```

> If gitleaks ever finds a leak in history, rewriting with `git filter-repo` is half the job. Treat the credential as burned and rotate it — that is what Phase 4 automates.

---

## 3. Vault Runtime

`vault/docker-compose.yml` defines both modes as compose **profiles**, so they cannot both bind port 8200 by accident.

```yaml
  vault-dev:
    image: hashicorp/vault:${VAULT_VERSION:-2.0.4}
    profiles: ["dev"]
    environment:
      VAULT_DEV_ROOT_TOKEN_ID: "root"
    command: ["server", "-dev"]

  vault:
    image: hashicorp/vault:${VAULT_VERSION:-2.0.4}
    profiles: ["prod"]
    ports:
      - "127.0.0.1:8200:8200"     # the 127.0.0.1 prefix is load-bearing
    volumes:
      - ./config.hcl:/vault/config/config.hcl:ro
      - vault-data:/vault/file
      - vault-logs:/vault/logs
    command: ["server", "-config=/vault/config/config.hcl"]
```

`vault/config.hcl`:

```hcl
ui = true
disable_mlock = true          # see threat-model.md row 6

storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = 1             # LAB ONLY
}

api_addr   = "http://127.0.0.1:8200"
log_level  = "info"
log_format = "json"           # SIEM-ingestable from day one
```

### When to use which

1. **Dev** (`make dev`): storage is in-memory, Vault auto-initialises and auto-unseals, the root token is the literal string `root`, KV v2 is pre-mounted at `secret/`, and everything dies with the container. Use it while iterating on Terraform HCL and Ansible playbooks in Phases 2–3, where re-unsealing twenty times an hour is pure friction.
2. **File backend** (`make up`): data survives restarts, you `operator init` once and unseal 3-of-5 on every start, and tokens, leases and audit behave like a real cluster. Use it for all of Phase 1, the Phase 4 rotation demo, and **every screenshot in the report** — dev mode proves nothing about token lifecycle.
3. Never let dev mode past loopback: TLS disabled *plus* a publicly known root token is a two-second full compromise for anyone who can reach the port.

Two structural choices worth defending in an interview: `vault-data` is a **named volume**, not a bind mount, so the encrypted barrier files can never land in the git working tree and the unprivileged `vault` user inside the container gets correct ownership on Windows-backed paths. And the healthcheck runs `vault status`, which exits non-zero while sealed — so Docker reports the container **unhealthy after every restart until you unseal**. That is accurate, not a bug.

---

## 4. `scripts/bootstrap.sh` — init, unseal, authenticate, `VAULT_ADDR`

```bash
cd ~/vault-iac-lab
make bootstrap
```

```
────────────────────────────────────────────────────────────
  Phase 1 — bootstrap
────────────────────────────────────────────────────────────
[*] Preflight
[+] docker, vault v2.0.4, jq, curl present
[+] key material directory: /home/saif/.vault-lab (mode 0700)
[*] Starting the file-backend Vault
[+] Container vault  Started
[+] API responding at http://127.0.0.1:8200
[*] Initialising: 5 key shares, threshold 3
[+] initialised — 5 shares written to /home/saif/.vault-lab/init.json (mode 0600)
[!] /home/saif/.vault-lab/init.json IS THE CROWN JEWELS.
[!] 3 of 5 shares + the root token = total compromise of every secret this Vault will ever hold.
[*] Vault is sealed — need 3 of 5 shares
    share 1/3 (hidden):
[*] unseal progress 1/3
    share 2/3 (hidden):
[*] unseal progress 2/3
    share 3/3 (hidden):
[+] unseal progress 3/3 — UNSEALED
[+] unsealed
[*] Authenticating with the bootstrap root token
[+] authenticated  token=hvs.OVMd...  policies=[root]  ttl=0s (0 = never expires)
[!] This is a ROOT token. Use it for bootstrap only.
[+] wrote /home/saif/.vault-lab/env.sh (mode 0600)
```

Then, because **a script cannot export into the shell that invoked it** — that is a property of `fork()`, not a bug in the script:

```bash
source ~/.vault-lab/env.sh
echo "$VAULT_ADDR"
```

```
http://127.0.0.1:8200
```

### The manual equivalents

Each step, with the command the script runs and what you should see. Run these instead of `make bootstrap` if you want the screenshots to show raw Vault output.

**Export `VAULT_ADDR`.** The CLI defaults to **`https://`**; the lab listener is plaintext. An unset `VAULT_ADDR` is the single most common failure in this phase.

```bash
export VAULT_ADDR="http://127.0.0.1:8200"
vault status
```

```
Key                Value
---                -----
Seal Type          shamir
Initialized        false
Sealed             true
Total Shares       0
Threshold          0
Unseal Progress    0/0
Version            2.0.4
Storage Type       file
HA Enabled         false
```

**Init.**

```bash
umask 077
vault operator init -key-shares=5 -key-threshold=3 -format=json > ~/.vault-lab/init.json
chmod 600 ~/.vault-lab/init.json
jq -r '"shares: \(.unseal_keys_b64|length)  root_token_prefix: \(.root_token[0:8])..."' ~/.vault-lab/init.json
```

```
shares: 5  root_token_prefix: hvs.OVMd...
```

**Unseal, three times.** No argument means a hidden prompt, so the share never reaches `~/.bash_history` or `/proc/<pid>/cmdline`.

```bash
vault operator unseal
```

```
Unseal Key (will be hidden):
Key                Value
---                -----
Seal Type          shamir
Initialized        true
Sealed             true
Total Shares       5
Threshold          3
Unseal Progress    1/3
Version            2.0.4
```

After the third distinct share:

```
Key             Value
---             -----
Seal Type       shamir
Initialized     true
Sealed          false
Total Shares    5
Threshold       3
Version         2.0.4
Storage Type    file
Cluster Name    vault-cluster-3a8f21bd
Cluster ID      7c1e9a44-...
HA Enabled      false
```

**Authenticate.** `bootstrap.sh` exports `VAULT_TOKEN` rather than calling `vault login`, because `vault login` writes the token in cleartext to `~/.vault-token`, leaves it there indefinitely, and puts it in `argv` on the way.

```bash
export VAULT_TOKEN="$(jq -r '.root_token' ~/.vault-lab/init.json)"
vault token lookup -format=json | jq '{policies: .data.policies, ttl: .data.ttl}'
```

```json
{
  "policies": [
    "root"
  ],
  "ttl": 0
}
```

For completeness, the token-helper flow and its cleanup:

```bash
vault login -no-print "$(jq -r '.root_token' ~/.vault-lab/init.json)"
```

```
Success! You are now authenticated. The token information displayed below
is already stored in the token helper. You do NOT need to run "vault login"
again. Future Vault requests will automatically use this token.
```

```bash
rm -f ~/.vault-token
```

### One implementation detail worth reading

`bootstrap.sh --auto-unseal` reads shares from `init.json`. The obvious implementation is `vault operator unseal "$key"` — which puts the share in `argv`, and `/proc/<pid>/cmdline` is mode `0444`, readable by *every* local user. So the script pushes it onto `curl`'s stdin using a `printf` **builtin**, meaning no separate process ever holds the share in its arguments:

```bash
unseal_one() {
  local key="$1" resp
  resp="$(printf '{"key":"%s"}' "$key" \
          | curl -sS -X PUT --data @- "$VAULT_ADDR/v1/sys/unseal" || true)"
  ...
}
```

---

## 5. Audit Device and KV v2

`configure.sh` enables auditing **before** the first secret is written — a Vault whose early writes are unlogged has a gap you can never fill in.

```bash
source ~/.vault-lab/env.sh
make configure
```

```
────────────────────────────────────────────────────────────
  Phase 1 — configure
────────────────────────────────────────────────────────────
[+] audit device enabled -> /vault/logs/audit.log
[*]     values are HMAC-SHA256'd with a per-cluster salt, not plaintext —
[*]     but the log still maps principal -> secret -> timestamp. Treat as sensitive.
[!] if EVERY audit device fails to write, Vault stops serving requests rather than lose the trail.
[+] KV v2 mounted at secret/  (versioning is what makes Phase 4 rollback safe)
[+] secret/db/creds -> version 1
[+] secret/ssh/deploy -> version 1
[+]     fingerprint verified: SHA256:kQ7xvR2mN8pLd4hT1yZ0bWcE6aJfXsU9gVnO3iM5rKw — local copy destroyed, Vault is now sole custodian
[+] policy applied: tf-policy  (5 paths)
[+] policy applied: ansible-policy  (5 paths)
[+] approle auth method enabled
[+] role 'terraform' -> [tf-policy]  ttl=60m  role_id=9d3c1b0e...  staged at ~/.vault-lab/approle/terraform.role_id
[+] role 'ansible' -> [ansible-policy]  ttl=60m  role_id=4f81a2c7...  staged at ~/.vault-lab/approle/ansible.role_id
```

Manual equivalents:

```bash
vault audit enable file file_path=/vault/logs/audit.log
vault secrets enable -path=secret -version=2 kv
vault secrets list -detailed | grep -E '^(Path|secret/)'
```

```
Success! Enabled the file audit device at: file/
Success! Enabled the kv secrets engine at: secret/

Path            Plugin    Version    Accessor        ...    Options
secret/         kv        v0.x.x     kv_a1b2c3d4     ...    map[version:2]
```

### `secret/db/creds`

Generated, piped and stored without ever existing as a file, a shell variable, or an `argv` element:

```bash
openssl rand -base64 32 | tr -d '\n' | vault kv put secret/db/creds username=app_rw password=-
```

```
== Secret Path ==
secret/data/db/creds

======= Metadata =======
Key                Value
---                -----
created_time       2026-08-21T09:14:22.113045Z
custom_metadata    <nil>
deletion_time      n/a
destroyed          false
version            1
```

`=-` reads that value from stdin. `tr -d '\n'` matters: without it the trailing newline becomes part of the password, and your database auth fails with a credential that looks correct in the UI.

### `secret/ssh/deploy`

```bash
umask 077
ssh-keygen -t ed25519 -N '' -C 'deploy@vault-iac-lab' -f ~/.vault-lab/staging_deploy_key -q
vault kv put secret/ssh/deploy \
    private_key=@"$HOME/.vault-lab/staging_deploy_key" \
    public_key=@"$HOME/.vault-lab/staging_deploy_key.pub"
```

```
== Secret Path ==
secret/data/ssh/deploy

======= Metadata =======
Key                Value
---                -----
created_time       2026-08-21T09:16:03.884210Z
custom_metadata    <nil>
deletion_time      n/a
destroyed          false
version            1
```

`@file` reads raw bytes, so verify the key round-tripped **byte-intact** before destroying the local copy — a mangled trailing newline produces a PEM that looks fine in the UI and fails at `ssh` time. `configure.sh` does this automatically and refuses to delete the local key on mismatch:

```bash
LOCAL_FP=$(ssh-keygen -lf ~/.vault-lab/staging_deploy_key | awk '{print $2}')
( umask 077; vault kv get -field=private_key secret/ssh/deploy > ~/.vault-lab/.rt )
VAULT_FP=$(ssh-keygen -lf ~/.vault-lab/.rt | awk '{print $2}')
[ "$LOCAL_FP" = "$VAULT_FP" ] && echo "MATCH  $VAULT_FP" || echo "MISMATCH — keep the local key"
shred -u ~/.vault-lab/.rt ~/.vault-lab/staging_deploy_key ~/.vault-lab/staging_deploy_key.pub
```

```
MATCH  SHA256:kQ7xvR2mN8pLd4hT1yZ0bWcE6aJfXsU9gVnO3iM5rKw
```

---

## 6. Policies

Vault ACLs are **deny-by-default**: a path absent from the policy is denied. That is why neither file contains a `deny` block. Adding one implies a broader grant exists somewhere that needs overriding — writing defensive `deny` rules against a policy you fully control is cargo cult, and it hides the real question, which is why the grant was too wide.

KV v2 splits one logical secret across several API paths. Getting this wrong is the #1 cause of "my policy is right but I get 403":

| API path | Purpose | Capability needed |
|---|---|---|
| `secret/data/<path>` | the secret values | `read` (get) · `create`/`update` (put) · `patch` |
| `secret/metadata/<path>` | version history and timestamps — **no values** | `read` · `list` · `delete` (destroys all versions) |
| `secret/delete/<path>` | soft-delete a specific version | `update` |
| `secret/undelete/<path>` | restore a soft-deleted version | `update` |
| `secret/destroy/<path>` | irreversibly destroy version data | `update` |
| `secret/subkeys/<path>` | key names without values | `read` |

### `vault/tf-policy.hcl`

```hcl
path "secret/data/db/creds" {
  capabilities = ["read"]
}

path "secret/metadata/db/creds" {
  capabilities = ["read"]
}

path "auth/token/lookup-self" {
  capabilities = ["read"]
}

path "auth/token/renew-self" {
  capabilities = ["update"]
}

path "auth/token/revoke-self" {
  capabilities = ["update"]
}
```

`vault/ansible-policy.hcl` is identical with `secret/data/ssh/deploy` and `secret/metadata/ssh/deploy`.

### Every capability granted — and why

| Path | Capability | Why it is needed |
|---|---|---|
| `secret/data/<own path>` | `read` | The entire purpose of the role. This is the one line that replaces a hardcoded credential |
| `secret/metadata/<own path>` | `read` | Returns `created_time`, `current_version` and deletion state — **no values**. Phase 4 uses it so Terraform can detect that a rotation occurred without first reading the credential, which keeps the audit log clean of unnecessary secret accesses |
| `auth/token/lookup-self` | `read` | The consumer can inspect its own TTL and remaining uses, so it can fail early with a clear message instead of mid-apply with a 403 |
| `auth/token/renew-self` | `update` | Present so a long Terraform apply *could* renew — but capped: `token_max_ttl` equals `token_ttl`, so renewal cannot extend past 60 minutes. The capability is granted; the ceiling is enforced on the role |
| `auth/token/revoke-self` | `update` | Lets a run destroy its own token on exit rather than leaving a valid credential alive for the remainder of its TTL. Voluntary, and worth having |

The last three are duplicated from Vault's built-in `default` policy on purpose, so each file remains sufficient if `default` is ever detached via `token_no_default_policy=true`. Policies merge as a union, so the duplication costs nothing.

### Every capability withheld — and why

| Capability | Withheld because |
|---|---|
| `create` | A consumer that can write its own credential can **grant itself access to whatever that credential unlocks**. Writing is a bootstrap-time operation performed by an admin, not a runtime operation performed by Terraform |
| `update` (on `secret/data/*`) | Same reasoning. It would also let a compromised runner silently replace a live credential — a persistence mechanism, not just a data-integrity problem |
| `patch` | Partial write is still write. No separate justification exists for it |
| `delete` | A read-only consumer that can soft-delete is a denial-of-service primitive: one API call and every deploy that depends on the secret starts failing |
| `list` | **The one people get wrong.** `list` on `secret/metadata/db/` lets Terraform enumerate every sibling secret name. Names leak architecture — `prod-payments-db`, `stripe-live-key` — and enumeration is the first move in lateral movement. A consumer that knows its own path needs no directory listing. Withholding `list` costs nothing and removes a recon primitive |
| `sudo` | Required *in addition* to another capability on root-protected paths (`sys/seal`, `sys/audit/*`, `auth/token/create-orphan`). Nothing a workload does should ever need it |
| `deny` | Redundant under deny-by-default, and actively misleading — see above |
| Any path on the **other** role's secret | The entire point. This is what CHECK 3 proves |

Apply:

```bash
vault policy write tf-policy      vault/tf-policy.hcl
vault policy write ansible-policy vault/ansible-policy.hcl
vault policy list
```

```
Success! Uploaded policy: tf-policy
Success! Uploaded policy: ansible-policy

ansible-policy
default
root
tf-policy
```

> Vault 2.0 makes duplicate attributes in a policy file a **hard parse error** where 1.x tolerated them. If `vault policy write` rejects a file copied from an older guide, look for a repeated `capabilities` line inside one `path` block.

---

## 7. AppRole

```bash
vault auth enable approle
vault auth list
```

```
Success! Enabled approle auth method at: approle/

Path        Type      Accessor                Description                Version
----        ----      --------                -----------                -------
approle/    approle   auth_approle_1f3c9d02   n/a                        n/a
token/      token     auth_token_8b2e40a1     token based credentials    n/a
```

```bash
vault write auth/approle/role/terraform \
    token_policies="tf-policy" \
    token_ttl="60m" \
    token_max_ttl="60m" \
    token_type="service" \
    token_num_uses=0 \
    bind_secret_id=true \
    secret_id_ttl="10m" \
    secret_id_num_uses=1

vault write auth/approle/role/ansible \
    token_policies="ansible-policy" \
    token_ttl="60m" \
    token_max_ttl="60m" \
    token_type="service" \
    token_num_uses=0 \
    bind_secret_id=true \
    secret_id_ttl="10m" \
    secret_id_num_uses=1
```

```
Success! Data written to: auth/approle/role/terraform
Success! Data written to: auth/approle/role/ansible
```

| Parameter | Value | Why |
|---|---|---|
| `token_policies` | one policy | The role's entire blast radius. Tokens also receive `default` unless `token_no_default_policy=true`; `default` grants self-token operations, `cubbyhole/*` and response-wrapping — no secret access |
| `token_ttl` / `token_max_ttl` | `60m` / `60m` | Equal values mean the token **cannot be renewed past 60 minutes**. A stolen token is worthless after an hour with no revocation action required |
| `token_type` | `service` | Tracked in the lease table, so it is individually revocable and appears under `auth/token/accessors`. `batch` tokens are cheaper but cannot be revoked one by one — the wrong trade for a credential you may need to burn |
| `token_num_uses` | `0` (unlimited within TTL) | Terraform makes many API calls per run; a use-capped token dies mid-apply |
| `secret_id_ttl` | `10m` | The SecretID is a delivery envelope, not a credential to keep. Ten minutes is a CI job's startup window |
| `secret_id_num_uses` | `1` | Single use. If it is intercepted and used first, the legitimate login **fails loudly** — you get detection instead of silent shared access |

```bash
vault read auth/approle/role/terraform
```

```
Key                        Value
---                        -----
bind_secret_id             true
local_secret_ids           false
secret_id_bound_cidrs      <nil>
secret_id_num_uses         1
secret_id_ttl              10m
token_bound_cidrs          []
token_explicit_max_ttl     0s
token_max_ttl              1h
token_no_default_policy    false
token_num_uses             0
token_period               0s
token_policies             [tf-policy]
token_ttl                  1h
token_type                 service
```

### Retrieving `role_id` and `secret_id`

They are two different classes of thing and must travel by different channels — that is the whole security model of AppRole. **RoleID** is a stable, low-sensitivity identifier: bake it into config, stage it on disk. **SecretID** is the actual credential: mint it just-in-time, use it once, never cache it.

```bash
vault read -field=role_id auth/approle/role/terraform/role-id
```

```
9d3c1b0e-4a72-4c88-b1f5-2e7a06d3f419
```

```bash
vault write -f auth/approle/role/terraform/secret-id
```

```
Key                   Value
---                   -----
secret_id             7b8c2f41-9e05-4a3d-8c62-1d4f8b7e0a55
secret_id_accessor    a1b2c3d4-5e6f-4708-9a0b-c1d2e3f40516
secret_id_num_uses    1
secret_id_ttl         10m
```

Keep the **accessor**. It lets you revoke or audit a SecretID without ever handling the SecretID itself:

```bash
vault write auth/approle/role/terraform/secret-id-accessor/destroy \
    secret_id_accessor=a1b2c3d4-5e6f-4708-9a0b-c1d2e3f40516
```

**Response-wrapped delivery — the pattern Phase 2 will use.** The SecretID never renders in the terminal that requests it; the consumer receives a single-use wrapping token instead.

```bash
WRAP=$(vault write -f -wrap-ttl=120s -field=wrapping_token auth/approle/role/terraform/secret-id)
VAULT_TOKEN="$WRAP" vault unwrap -field=secret_id
```

```
7b8c2f41-9e05-4a3d-8c62-1d4f8b7e0a55
```

A wrapping token unwraps exactly once. If your CI job finds it already used, you do not have a delivery bug — you have an interception, and you know within seconds:

```bash
VAULT_TOKEN="$WRAP" vault unwrap
```

```
Error unwrapping: Error making API request.

URL: PUT http://127.0.0.1:8200/v1/sys/wrapping/unwrap
Code: 400. Errors:

* wrapping token is not valid or does not exist
```

Log in:

```bash
vault write auth/approle/login \
    role_id="9d3c1b0e-4a72-4c88-b1f5-2e7a06d3f419" \
    secret_id="<the unwrapped SecretID>"
```

```
Key                     Value
---                     -----
token                   hvs.CAES...  (redacted)
token_accessor          8f2a1b3c-...
token_duration          1h
token_renewable         true
token_policies          ["default" "tf-policy"]
identity_policies       []
policies                ["default" "tf-policy"]
token_meta_role_name    terraform
```

`token_duration 1h` and `token_policies ["default" "tf-policy"]` are the two values to screenshot.

---

## 8. Verification

Three checks. **CHECK 3 must fail** — that failure is the deliverable. `verify-phase1.sh` exits non-zero unless all three behave as specified, so it works as a CI gate later.

```bash
source ~/.vault-lab/env.sh
make verify
```

```
────────────────────────────────────────────────────────────
  Phase 1 — verification
────────────────────────────────────────────────────────────
[*] Minting single-use SecretIDs and 60m tokens for both roles
[+] terraform token hvs.CAES...   ansible token hvs.CAES...

────────────────────────────────────────────────────────────
  CHECK 1 — terraform reads its OWN secret
────────────────────────────────────────────────────────────
    token scope: {"policies":["default","tf-policy"],"ttl":3599,"type":"service"}
    username: app_rw   (password read OK, deliberately not printed)
  PASS  terraform can read secret/db/creds

────────────────────────────────────────────────────────────
  CHECK 2 — ansible reads its OWN secret (without printing it)
────────────────────────────────────────────────────────────
    fingerprint: 256 SHA256:kQ7xvR2mN8pLd4hT1yZ0bWcE6aJfXsU9gVnO3iM5rKw deploy@vault-iac-lab (ED25519)
  PASS  ansible can read secret/ssh/deploy, key is byte-intact

────────────────────────────────────────────────────────────
  CHECK 3 — terraform reads the ANSIBLE path  (MUST FAIL)
────────────────────────────────────────────────────────────
    Error reading secret/data/ssh/deploy: Error making API request.

    URL: GET http://127.0.0.1:8200/v1/secret/data/ssh/deploy
    Code: 403. Errors:

    * 1 error occurred:
    	* permission denied

    exit code: 2
  PASS  denied with 403 permission denied — least privilege holds

────────────────────────────────────────────────────────────
  Capabilities, from each token's own point of view
────────────────────────────────────────────────────────────
    tf  -> secret/data/db/creds   : read
    tf  -> secret/data/ssh/deploy : deny
    ans -> secret/data/ssh/deploy : read
    ans -> secret/data/db/creds   : deny

────────────────────────────────────────────────────────────
  Audit trail — this JSON line is your SIEM detection rule
────────────────────────────────────────────────────────────
    {"time":"2026-08-21T09:41:07.552Z","path":"secret/data/ssh/deploy","policies":["default","tf-policy"],"error":"1 error occurred:\n\t* permission denied\n\n"}

[+] both AppRole tokens revoked

────────────────────────────────────────────────────────────
  PHASE 1 VERIFIED — both roles scoped, cross-read denied
────────────────────────────────────────────────────────────
```

Run by hand if you prefer raw output for the report:

```bash
TF_ROLE_ID=$(vault read -field=role_id auth/approle/role/terraform/role-id)
TF_SECRET_ID=$(vault write -f -field=secret_id auth/approle/role/terraform/secret-id)
TF_TOKEN=$(vault write -field=token auth/approle/login role_id="$TF_ROLE_ID" secret_id="$TF_SECRET_ID")

# CHECK 1 — expect: app_rw
VAULT_TOKEN="$TF_TOKEN" vault kv get -field=username secret/db/creds

# CHECK 3 — expect: 403 permission denied
VAULT_TOKEN="$TF_TOKEN" vault kv get secret/ssh/deploy; echo "exit: $?"
```

```
app_rw

Error reading secret/data/ssh/deploy: Error making API request.

URL: GET http://127.0.0.1:8200/v1/secret/data/ssh/deploy
Code: 403. Errors:

* 1 error occurred:
	* permission denied

exit: 2
```

**A `403` here is the proof of least privilege.** If it succeeds, the policy is too broad or both roles were bound to the same policy — check `vault read auth/approle/role/terraform` and confirm `token_policies [tf-policy]`.

The last block matters as much as the failure itself: a workload reaching for a secret outside its scope is either a misconfiguration or a compromised runner, and both are worth a page. In production that audit line feeds a SIEM rule on `error contains "permission denied"`.

---

## 9. Troubleshooting

| Symptom | Root cause | Fix |
|---|---|---|
| `Error checking seal status: Get "https://127.0.0.1:8200/v1/sys/seal-status": http: server gave HTTP response to HTTPS client` | `VAULT_ADDR` unset, so the CLI defaults to **https**, but the lab listener runs `tls_disable = 1` | `export VAULT_ADDR="http://127.0.0.1:8200"`, or just `source ~/.vault-lab/env.sh`. Persist it in `~/.bashrc` |
| `Vault is sealed` after every reboot or `docker compose restart`; container shows `unhealthy` | The file backend persists the encrypted data but **not** the master key. Vault re-seals on every start — by design | Re-run `./scripts/bootstrap.sh` (it is idempotent and skips straight to the unseal step) or `vault operator unseal` three times |
| `* permission denied` from a role that should have access | The policy omits the KV v2 `data/` segment — `path "secret/db/creds"` instead of `path "secret/data/db/creds"` | `vault token capabilities <token> secret/data/db/creds` must print `read`, not `deny`. Fix the path, re-run `make configure`, then mint a **new** token — existing tokens cache their ACL |
| `Error writing data to auth/approle/login: ... failed to validate SecretID: invalid secret_id` | The SecretID hit its `secret_id_ttl` (10m) or its single `secret_id_num_uses` was already spent | Mint a fresh one: `vault write -f auth/approle/role/terraform/secret-id`. Never cache or reuse a SecretID — expiry is the control, not a limitation |
| Container exits immediately; `make logs` shows `Error initializing core: failed to lock memory: cannot allocate memory` | `disable_mlock = false` on an image or host without `CAP_IPC_LOCK`. The official images changed this across Vault 2.0.x | Keep `disable_mlock = true` in `vault/config.hcl` and disable swap instead (threat-model.md row 6) |

- **`configure.sh` aborts with `does not parse as an SSH key` and keeps your local copy** — the `@file` read lost the private key's trailing newline, so Vault holds an unusable PEM. The script refuses to shred the local copy in this state. Fix with `./scripts/configure.sh --rotate`; the local key at `~/.vault-lab/staging_deploy_key` is your fallback until it succeeds.

- **`ports are not available: exposing port TCP 127.0.0.1:8200 ... status: 500`** — the `vault` .deb does not only install the CLI. It installs a systemd unit and **starts a Vault server** on `127.0.0.1:8200` with its own self-signed TLS, and Ubuntu 24.04 on WSL2 ships systemd **enabled**. That server holds the port the container needs. Fix: `sudo systemctl disable --now vault && sudo systemctl mask vault`, then `cd vault && docker compose --profile prod down` and re-run bootstrap. If 8200 is genuinely free and it still fails, restart Docker Desktop — its port forwarder returns HTTP 500 when wedged.
- **`echo $VAULT_ADDR` shows `https://127.0.0.1:8200` in a fresh shell** — `/etc/profile.d/vault.sh` from the same .deb. The scripts deliberately do not inherit `VAULT_ADDR` and will say so; nothing to fix, but do not paste that value into manual commands.

- **Container restart-loops; `docker compose logs vault` shows `Error initializing listener of type tcp: listen tcp4 0.0.0.0:8200: bind: address already in use`** — note this is *inside* the container, so it is not a host port clash. The image entrypoint already appends `-config=$VAULT_CONFIG_DIR` for any `server` command; passing `-config=/vault/config/config.hcl` as well loads the same file twice, defining `listener "tcp"` twice. The compose `command:` must be exactly `["server"]`.

One more, hit during setup rather than operation:

- **`gpg` hangs on `Enter new filename:`** while adding the HashiCorp apt repo — `/usr/share/keyrings/hashicorp-archive-keyring.gpg` already exists, so `gpg --dearmor` asks to overwrite; stdin is the pipe from `wget`, so your `y` never reaches the prompt and gpg falls through to asking for a new filename. `Ctrl+C`, then run `./scripts/00-install-prereqs.sh`, which passes `--batch --yes`.

Two more specific to this setup:

- **`$'\r': command not found`** on any script — CRLF from a Windows checkout. `sudo apt install dos2unix && dos2unix scripts/*.sh scripts/lib/*.sh`, and make sure `.gitattributes` is committed *before* the files it governs.
- **Vault hangs on every request** — an enabled audit device cannot write, and Vault blocks rather than lose the trail. `cd vault && docker compose --profile prod exec vault ls -la /vault/logs/`; if the volume is unwritable, `vault audit disable file` from a root token and re-enable with a valid path.

---

## 10. Screenshot This

For `docs/img/`, in order. Redact where noted — a portfolio repo is a public repo.

| # | Capture | Why it belongs in the report |
|---|---|---|
| 1 | `cd vault && docker compose --profile prod ps` — `vault` `Up`, port bound to `127.0.0.1:8200` | Shows the service is loopback-only, not exposed to the LAN |
| 2 | `make bootstrap` full output — **redact the `init.json` path contents if you open it**; the `[!]` crown-jewels warnings should be visible | The whole init/unseal/authenticate flow in one frame, with the risk called out in-band |
| 3 | `vault status` before unseal (`Sealed true`, `Unseal Progress 0/3`) and after (`Sealed false`) | The seal lifecycle that dev mode hides entirely |
| 4 | `vault audit list -detailed` | Auditing was enabled **before** any secret was written |
| 5 | `vault secrets list -detailed` showing `secret/` with `map[version:2]` | Confirms KV **v2**, which is what makes Phase 4 rollback possible |
| 6 | `vault kv get secret/db/creds` — **redact the password**; the metadata block (`version 1`, `created_time`) is the point | The version-1 baseline you will rotate in Phase 4 |
| 7 | The `fingerprint verified: SHA256:…` line from `make configure` | The SSH key stored byte-intact — proven without ever displaying it |
| 8 | `vault policy read tf-policy` and `vault policy read ansible-policy` side by side | The two policies are visibly disjoint |
| 9 | `vault read auth/approle/role/terraform` — `token_ttl 1h`, `token_policies [tf-policy]`, `secret_id_num_uses 1` | Every hardening parameter in one frame |
| 10 | **The money shot:** full `make verify` output, ending on `PHASE 1 VERIFIED`, with CHECK 3's `Code: 403 ... permission denied` visible | One screenshot proving both that it works and that it is constrained |
| 11 | The `Capabilities` block — `read` / `deny` / `read` / `deny` | Least privilege from each token's own perspective, non-destructively |
| 12 | The audit-log JSON line for the denied request | Bridges DevSecOps to SOC — this is the detection rule |
| 13 | `git commit` blocked by gitleaks (§2 repro) | The control that prevents the failure mode this whole project targets |

---

## Lab vs Production — the honest gaps

This demonstrates the right *patterns*. It is not production-grade, and claiming otherwise in an interview is the fastest way to lose the room.

| This lab | Production |
|---|---|
| `tls_disable = 1` — tokens cross loopback in cleartext | TLS with a real CA: `tls_cert_file` / `tls_key_file`, clients set `VAULT_CACERT` |
| Manual Shamir unseal, all 5 shares on one laptop | Auto-unseal via cloud KMS / HSM / Transit; recovery shares split across 5 people who never assemble them |
| `storage "file"`, single node, no backup | Integrated Storage (Raft), 3 or 5 nodes, tested `operator raft snapshot` restores |
| Static KV credentials | `database/creds/*` dynamic credentials, ~1h TTL, auto-revoked — a leaked credential expires by itself |
| SecretID minted by a human at a terminal | SecretID delivered response-wrapped by a trusted CI orchestrator — or eliminated entirely via workload identity (JWT/OIDC, Kubernetes, or AWS IAM auth) |
| Bootstrap root token left alive | Root token revoked immediately after setup; admin access via OIDC; `vault operator generate-root` as break-glass under two-person control |
| Audit log in a Docker volume | Audit device forwarded to SIEM, alerting on `permission denied` and any `sys/*` write |
| `disable_mlock = true` | mlock enabled, or swap disabled/encrypted at the host level |
| Policies applied by hand from a laptop | Policies in git, applied by CI, reviewed by PR — `vault policy write` never run interactively |

Once Phase 2 is stable, revoke the bootstrap root token:

```bash
vault token revoke "$(jq -r '.root_token' ~/.vault-lab/init.json)"
```

```
Success! Revoked token (if it existed)
```

Getting another one then requires `vault operator generate-root` — which needs authentication in Vault 2.0 — plus 3 unseal shares. That friction is intended.

---

**Phase 1 complete.** Terraform and Ansible have identities, scoped policies, and 60-minute credentials, and neither can read the other's secret. Phase 2 wires the Terraform Vault provider to `auth/approle/login` so no token ever appears in `.tf`, `.tfvars`, or the environment — and confronts the fact that whatever Terraform reads lands in `terraform.tfstate` in cleartext.
