# Trusted Secrets Pipeline — Vault + IaC

[![CI](https://github.com/Saifeddin0Nairi/vault-iac-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/Saifeddin0Nairi/vault-iac-lab/actions/workflows/ci.yml)

> First built in August 2026. This repository was rebuilt in December 2026 from
> the archived phases, so the commit dates are those of the rebuild.

**The internship report** (PDF, 83 pages, in English):
[`report/Rapport_Summer_internship_2026.pdf`](report/Rapport_Summer_internship_2026.pdf).
It describes the lab of August 2026. Two of its next steps were built since then:
[GitHub Actions logs in to Vault with no stored secret](docs/bonus-github-oidc.md),
and [SSH certificates signed by Vault](docs/bonus-ssh-certificates.md).

Terraform and Ansible get their credentials from HashiCorp Vault at run time,
and nothing secret is ever written to this repository, to `terraform.tfstate`,
or to an Ansible log. Every identity is scoped to the paths it actually needs,
and six commands **must fail** to prove it. Four phases, built and verified on
WSL2 over four weeks; `make verify-all` is the only status that counts.

```mermaid
flowchart LR
  OP["OPERATOR<br/>userpass login<br/>operator-policy · 35 paths · no wildcards<br/>token_ttl 8h"]

  subgraph VAULT["Vault 2.0.4 · file backend · 127.0.0.1:8200"]
    KV["KV v2 at secret/<br/>db/creds · ssh/deploy<br/>ssh/deploy-pub · ansible/become"]
    DBE["database engine<br/>creds/terraform · 1h lease"]
    AR["AppRole<br/>terraform · ansible"]
    AUD["audit device<br/>/vault/logs/audit.log"]
  end

  TF["Terraform 1.15.8<br/>tf-policy · read only"]
  AN["ansible-core 2.21.2<br/>ansible-policy · read only"]
  PG[("PostgreSQL 17<br/>appdb")]
  TGT["vault-lab-ssh-target<br/>deploy@127.0.0.1:2222"]

  OP -- "writes every secret · rotates · closes the window" --> KV
  OP -- "provisions the role" --> DBE
  OP -- "mints a wrapped single-use SecretID" --> AR

  AR -. "60m token · secret_id_num_uses=1" .-> TF
  AR -. "60m token · one login per play" .-> AN

  TF -- "ephemeral · never in tfstate" --> DBE
  TF -- "public key only" --> KV
  AN -- "private key · become password" --> KV

  DBE -- "creates a 1h role" --> PG
  TF -- "docker_container · PUBLIC_KEY" --> TGT
  AN -- "SSH from agent · sudo from Vault" --> TGT

  VAULT --> AUD

  TF x-.-x|"403 · private key"| KV
  AN x-.-x|"403 · cannot write its own password"| KV
```

Solid arrows are what happens. The two crossed links are what **must not**, and
`make verify` / `make verify2` / `make verify3` / `make verify4` prove each one
with a real `403` measured from the denied identity's own token.

## Phases

| Phase | Scope | Status |
|---|---|---|
| **1** | Vault deploy · KV v2 · policies · AppRole | ✅ complete — [`docs/phase1-vault-approle.md`](docs/phase1-vault-approle.md) |
| **2** | Terraform AppRole auth · dynamic DB creds · state hygiene | ✅ complete — [`docs/phase2-terraform-vault.md`](docs/phase2-terraform-vault.md) |
| **3** | Ansible runtime lookup · sudo password + SSH key from Vault | ✅ complete — [`docs/phase3-ansible-vault.md`](docs/phase3-ansible-vault.md) |
| **4** | Zero-touch rotation · the N-1 window · operator identity · incident response | ✅ complete — [`docs/phase4-rotation.md`](docs/phase4-rotation.md) |

Every place a secret can still reach disk in this design, and what stops it, is
enumerated in [`docs/threat-model.md`](docs/threat-model.md) — 46 numbered rows.

## Stack

| | Version | Note |
|---|---|---|
| Vault | 2.0.4 | container, `file` storage, `disable_mlock = true` |
| Terraform | 1.15.8 | **>= 1.11 required** — 1.10 added ephemeral resources, 1.11 write-only arguments |
| ansible-core | 2.21.2 | **>= 2.17 required** by `community.hashi_vault` 7.x. Ubuntu 24.04's apt package is 2.16 |
| `community.hashi_vault` | 7.1.0 | plus `hvac` 2.4.0, importable by the same interpreter that runs ansible-core |
| PostgreSQL | `postgres:17-alpine` | published on `127.0.0.1:15432` only |
| `hashicorp/vault` | 5.11.0 | exact version, hashes in `.terraform.lock.hcl` |
| `cyrilgdn/postgresql` | 1.27.0 | exact version |
| `kreuzwerker/docker` | 3.9.0 | `env` is `ForceNew`, which is why a key rotation replaces the target |
| gitleaks · shellcheck | 8.30.1 · 0.10.0 | pre-commit gates |

## How to run it

The repo lives in **WSL's own filesystem** at `~/vault-iac-lab`, not under
`/mnt/d/`. From cold:

```bash
./scripts/00-install-prereqs.sh   # jq, curl, Vault CLI, docker check — idempotent
make hooks                        # gitleaks / shellcheck / terraform pre-commit gates
make bootstrap                    # start Vault, init 5 shares / threshold 3, unseal
source ~/.vault-lab/env.sh

make configure                    # audit device, KV v2, secrets, policies, AppRole
make verify                       # 3 checks — the third MUST fail

make configure2                   # PostgreSQL, database engine, Phase 2 policy paths
make tf-init && make tf-plan && make tf-apply
make verify2                      # CHECK 4 MUST fail

make configure3                   # secret/ansible/become + Phase 3 policy paths
make ansible-deps                 # community.hashi_vault; hvac is a separate install
make ansible-run                  # sudo password + SSH key fetched at run time
make verify3                      # CHECK 2 MUST fail

make configure-operator           # the human identity — still as root
source ./scripts/operator-env.sh
make operator-probe               # read the DENY column
make revoke-root-yes              # only after running the whole lab as the operator

make verify-all                   # THE gate: 60 checks, sections A–I, one exit code
```

`make help` lists every target. **Read
[`docs/phase4-rotation.md`](docs/phase4-rotation.md) §8 before
`make configure-operator`** — the order in §10.6 is not optional, and
`verify-phase4.sh` CHECK 8 stays red until root is actually revoked.

### Coming back to it (day 2, after a reboot)

Vault re-seals on every restart — that is the file backend working as designed.

```bash
cd ~/vault-iac-lab
make resume                       # starts the container and unseals it
source ./scripts/operator-env.sh  # log in; rewrites ~/.vault-lab/env.sh
make verify-all
```

### Rotation, and what to do when something leaks

```bash
make rotate-plan       # what a rotation would do. Changes nothing.
make rotate            # the become password, through the N-1 window
make rotate-keys       # the SSH keypair. REPLACES the target container.
make close-window      # measure every consumer. Destroys nothing.
make close-window-yes  # IRREVERSIBLE: destroy version N-1

make incident          # the audit log, asked all eight incident questions
make recover-root      # the generate-root ceremony, printed. Findable at 3am.
```

### The live demo

`tools/demo.sh` goes through the whole pipeline in ten steps, in the order of
the report. Enter runs the next command, and each step ends on the lines that
matter. Three of the ten are refused, or fail, on purpose.

```bash
./tools/demo.sh start   # after a restart: open Vault, log in, check everything
./tools/demo.sh ready   # only the check
./tools/demo.sh list    # the ten steps, with the figures of the report
./tools/demo.sh         # the demo
./tools/demo.sh bonus   # one step more: an SSH key that lives for five minutes
```

## On GitHub: the whole lab, on every push

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) starts from an empty
machine and goes through the four weeks in order:

1. **Secret scan** of the pushed commits with gitleaks, before anything else
2. **Trivy**: configuration mistakes, and a second look for secrets
3. **Pinned tools**, each download checked against its SHA-256
4. **Code checks**: the whole history scanned again, commit hooks, shellcheck,
   `terraform fmt`, file checksums
5. **Weeks 1 to 4**: the lab is built, the sudo password and the SSH key are
   rotated, and root hands over to the operator. The commands that must fail
   have to fail there too, and the last step ends on
   `60 passed   0 failed   0 skipped`
6. **Evidence**: the output of every step, scanned for secrets, then kept with
   the run

The job needs no secret from GitHub. The lab creates its own, and they disappear
with the machine. Every action is pinned to a full commit SHA, and the job's
token can only read the code.

The same script runs on a laptop:

```bash
./tools/install-tools.sh   # the exact versions of the table above, no sudo
./tools/lab.sh all         # every week, in order, stops at the first failure
```

Each link opens the code as it was after that stage:

| Version | What it adds | `make verify-all` |
|---|---|---|
| [`phase1-working`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/be373255fc52e52fca2742c400fee2a9a64b39d0) | Week 1: Vault, access policies, AppRole | not written yet: `make verify`, 3 checks |
| [`phase2-rev3`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/10797d06ce09708b32de431904370ab0bc95e30c) | Week 2: Terraform, one-hour database logins | 49 passed |
| [`phase3-verified`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/35c2d1d1bb9906335543abbac0b8bddf17bbd5ea) | Week 3: Ansible, SSH key and sudo password at run time | 58 passed |
| [`phase4.1-verified`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/622f392208606bc7c837892aecec5292b011b6be) | Week 4: a new sudo password, the same code | 59 passed |
| [`phase4.2-verified`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/c9caa7f84e4c2385a8dcf695df666b8ccd42147a) | Week 4: a new SSH key, the window, a host left behind | 59 passed |
| [`phase4.3-verified`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/9e4b775ef1775e7805d5b8da98661af544c25881) | Week 4: a named operator, the root token revoked | 60 passed |

### Bonus: GitHub logs in to Vault, no stored secret

A second job runs on `main` after the lab has passed. GitHub signs an identity
token for that job, and Vault accepts it for one repository and one branch. The
job gets Terraform's policy for ten minutes and no other right, and nothing has
to be stored in the settings of the repository. Six checks prove it, and four of
them must fail: [`docs/bonus-github-oidc.md`](docs/bonus-github-oidc.md).

### Bonus: SSH keys that Vault signs for five minutes

The four weeks store one SSH key in Vault and rotate it. Here no user key is
stored: every Ansible run makes its own, Vault signs it for five minutes, and a
second server trusts only that signature. Eight checks prove it, and five of
them must be refused. A third job runs them on every push:
[`docs/bonus-ssh-certificates.md`](docs/bonus-ssh-certificates.md).

```bash
make cert-ca           # once, with the root token: Vault gets a signing key
make cert-server       # the second server
make cert-run          # one run with its own signed key
make cert-check        # the eight checks
```

## Evidence

[`evidence/`](evidence/README.md) holds one picture for every command of the
four weeks and of the SSH certificate bonus, taken on the computer that runs the
lab, and the screens of the report. The full output of each command is next to
its picture as text: it was compared with every live secret of the lab, and
gitleaks reads it before every commit.

## Security decisions and trade-offs

This is a portfolio lab. Every one of the following is a real limitation of
**this build**, not a generic disclaimer, and each is either recorded in
`docs/threat-model.md` or demonstrated by a command in this repo.

**1. One person holds all five unseal shares, and `generate-root` still works
after the revocation.** Phase 4.3 revokes the bootstrap root token — and
`~/.vault-lab/init.json` is exactly as dangerous afterwards, because 3 of its 5
shares reconstruct a root token through `vault operator generate-root`. (Vault 2.0
also asks for one line in its configuration file, which the same person can write;
`make recover-root` prints the steps.) The risk
**moved**, from a bearer token anyone reading the file could replay to a ceremony
someone has to perform. It did not leave. `verify-phase4.sh` CHECK 8 prints that
qualifier on every run so the number is never quoted without it. *Rows 1, 42, 44.*

**2. No TLS anywhere.** Vault is on plain `http` over loopback, and the
Vault→PostgreSQL connection string carries `sslmode=disable`. Tokens and the
database root password cross both hops in cleartext. Acceptable only because
nothing but this host can reach either port — which is why the compose bindings
are `127.0.0.1:8200:8200` and `127.0.0.1:15432:5432` and not `0.0.0.0`.

**3. `disable_mlock = true`, and the compensating control lives outside the
repo.** Vault cannot lock its memory, so barrier keys can reach swap. WSL2's
default `swap=0` is what makes that acceptable here — and that setting is in
`%UserProfile%\.wslconfig` on the Windows side, where nothing in this repository
can assert it and no `git clone` will carry it.

**4. Rotating the SSH keypair destroys and recreates the host.** `PUBLIC_KEY` is
an element of `docker_container.env`, and `env` is `ForceNew` on
`kreuzwerker/docker`. That is honest immutable infrastructure and it is why a
single Ansible run repairs everything the replacement removed — but it means
this lab **never demonstrates the pet-server case**: add the new key to
`authorized_keys`, prove every client has switched, and only then remove the old
one. That sequence has no window here because it never has to run.

**5. The rotation window is proven against exactly one host — and one you can
`docker exec` into.** "Have all consumers caught up?" is answerable here by
inspecting one container's `/etc/shadow`. `make close-window` does exactly that
and refuses without `--yes`. The uninspectable-consumer path — §5.3 — is
reasoned about and **never exercised**, and enumerating consumers with
`docker inspect` is precisely the part that does not scale.

**6. `secret/ssh/deploy` version N-1 is still readable.** Rotating the keypair
**adds** a version; it does not remove one, and `ansible-policy` grants `read` on
the data path. Nothing in this project closes the keypair's own window, because
the measurement that would justify destroying it — *no host anywhere still
trusts the old public key* — is a claim about a fleet this lab does not have.
Left open deliberately rather than closed unmeasured. *Row 36.* The second bonus
is the way out: a key that ends by itself needs no such measurement.

**7. The audit log is deletable by anyone in the `docker` group.** Every
investigative claim in §9 rests on `/vault/logs/audit.log` in the `vault-logs`
named volume. `docker volume rm vault-logs` and it is gone with no trace it ever
existed. There is no off-box copy and no sequence number to notice a gap in.
`docker` membership is root-equivalent on the host anyway — this is one
consequence of that, not a separate flaw. *Row 43.*

**8. The secret scan on GitHub runs after the push.** The commit hook stops a
secret before it enters Git, but only on a machine where `make hooks` has been
run, and `git commit --no-verify` walks past it. GitHub Actions repeats the scan
on every push, where nobody can skip it. That scan **detects** a leak and cannot
prevent one: by then the value is on GitHub, and the answer is to rotate it. The
first commit of this repository is the scanner itself, because **a gate installed
on day two cannot protect day one**.

**9. The operator identity can still rewrite both machine policies.** All three
`configure*.sh` scripts re-apply `tf-policy` and `ansible-policy`, so
`operator-policy` holds write on those two paths. That is two hops to
root-equivalent: widen `tf-policy`, mint a terraform SecretID, log in as a role
that is now root-equivalent. It is **detected, not prevented** — the operator
cannot write its *own* policy, every ACL write is query 5 of
`scripts/incident-response.sh`, and CHECK 7 asserts against the **live** policies
that neither has grown `sudo` or a dangerous wildcard. Naming it beats hiding
it. *Row 45.*

**10. The audit log proves access, never content — and for low-entropy fields,
not even that is guaranteed.** Values are HMAC-SHA256 with a per-cluster salt.
That is real protection for a 32-character password and none at all for a KV
version number, whose candidate space is about ten values: anything holding
`sys/audit-hash/file` can recover it by enumeration. `operator-policy` denies
that path for exactly this reason, and
`./scripts/incident-response.sh kv-version-probe` **measures** what your build
actually records rather than assuming. *Row 46.*

## The one rule

**No secret, key share, token or SecretID ever enters this repository.**
All of it lives in `~/.vault-lab/` (mode `0700`), outside the git tree, and the
`block-vault-artifacts` pre-commit hook fails the commit by filename if you try
— including `terraform/tfplan`, which holds every non-ephemeral input Terraform
resolved in the clear.

## Requirements

WSL2 Ubuntu · Docker Desktop with WSL integration enabled · Vault CLI · `jq` ·
`curl` · `openssl` · `ssh-keygen`

`./scripts/00-install-prereqs.sh` installs the Phase 1 prerequisites and is safe
to re-run. It does **not** install Terraform or Ansible.

**Terraform** comes from the HashiCorp apt repo that script already configures.
**Ansible does not.** Phase 3 needs **ansible-core >= 2.17** — Ubuntu 24.04's
apt package is 2.16, which cannot install `community.hashi_vault` 7.x at all.
Use `pipx`, and look before you install: `ansible` and `ansible-core` are
different packages and pipx makes one venv per package.

```bash
pipx list | grep -E 'package (ansible|ansible-core)'

# nothing listed:
sudo apt-get install -y pipx
pipx install ansible-core && pipx inject ansible-core hvac && pipx ensurepath

# "package ansible" already there: keep it, inject into IT
pipx inject ansible hvac
```

Installing both leaves two cores with the `~/.local/bin` shims pointing at only
one of them and `hvac` quietly injected into the other. The recovery, and the
three commands that prove which venv is actually running, are in
[`docs/phase3-ansible-vault.md`](docs/phase3-ansible-vault.md) §2.

Do **not** paste the HashiCorp apt lines by hand — `gpg --dearmor` prompts to
overwrite an existing keyring, and because stdin is the pipe from `wget` the
prompt cannot be answered. The script passes `--batch --yes` to avoid it.

> **This is a portfolio lab, not a production deployment.** The section above
> says where it falls short and why. Nothing here has run outside one laptop and
> GitHub's test machines.
