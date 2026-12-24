# Bonus: GitHub Actions logs in to Vault without a stored secret

The report ends with a list of next steps, and one of them is to let the
CI/CD pipeline log in with JWT/OIDC. This page is that step. It comes after the
four phases and changes nothing in them.

## 1. The problem it removes

Terraform logs in to Vault with an AppRole. The RoleID is an identifier, and the
SecretID is the credential, so someone has to hand it over. On a laptop the
operator does that with a wrapped SecretID that works once. A pipeline has no
operator beside it. The usual answer is to store a credential in the settings of
the GitHub repository, which brings back a secret that lives for months and has
to be rotated.

GitHub can sign an identity token for each job instead. The token says which
repository, branch, commit and run is asking. It expires after a few minutes.
Vault checks the signature with GitHub's public keys and gives a token of its own.

## 2. What happens in the job

```mermaid
sequenceDiagram
  participant J as GitHub Actions job
  participant G as GitHub's token service
  participant V as Vault
  J->>G: identity token for audience "vault-iac-lab"
  G-->>J: signed token: repository, ref, run_id, sha
  J->>V: login on auth/github, role "terraform"
  V->>G: public keys (once, then cached)
  V-->>J: Vault token, tf-policy, 10 minutes
  J->>V: read secret/db/creds
  V-->>J: allowed
  J->>V: read secret/ssh/deploy
  V-->>J: 403
```

## 3. What Vault accepts

`scripts/configure-github-oidc.sh` writes one role. All four conditions must hold:

| Condition | Value | What it stops |
|---|---|---|
| Issuer and signature | `https://token.actions.githubusercontent.com` | a token that GitHub did not sign, or that was changed afterwards |
| `aud` | `vault-iac-lab` | a token made for another service and replayed here |
| `repository` | `Saifeddin0Nairi/vault-iac-lab` | the same workflow running in a copy of this repository |
| `ref` | `refs/heads/main` | a run on another branch |

The repository and the branch are written in `scripts/lib/github-oidc.sh`. The
script never takes them from the environment of the job, because the job is what
is being checked.

The Vault token carries `tf-policy`, the same policy Terraform has on the laptop.
A pipeline that is taken over can read what Terraform reads, for ten minutes. It
cannot read the SSH private key or the sudo password.

## 4. The six checks

`scripts/verify-github-oidc.sh` runs inside the job. Four of the six must fail:

| Check | Expected |
|---|---|
| 1. The job logs in | `default` and `tf-policy`, 10 minutes |
| 2. It reads `secret/db/creds` | allowed |
| 3. It reads `secret/ssh/deploy` | **403** |
| 4. A token made for another audience | **refused**: audience |
| 5. A role that belongs to the branch `release` | **refused**: `ref` |
| 6. A token whose repository name was changed | **refused**: signature |

The audit log then names the run, the commit and the person behind each request,
because the role copies `run_id`, `sha` and `actor` from the token.

## 5. Limits

- The Vault in this job is built on GitHub's machine and disappears with it. A
  real deployment has one Vault that GitHub's machines can reach over TLS.
- `id-token: write` belongs to this job alone. Any step of a job that has it can
  ask for a token, so the job runs only on `main`, never for a pull request.
- Repository names can be reused after a rename or a deletion. A Vault that lives
  for years should also bind `repository_id`, which never changes.
- It works only inside GitHub Actions. On a laptop the AppRole stays the way in.
