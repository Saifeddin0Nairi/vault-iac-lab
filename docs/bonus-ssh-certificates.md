# Bonus: SSH certificates signed by Vault

The lab names this step three times: in the last table of
[week 3](phase3-ansible-vault.md), and in rows 28 and 36 of the
[threat model](threat-model.md). Each time it says what a company would do
instead of storing an SSH key. This page does it. It comes after the four weeks
and changes nothing in them.

## 1. The problem it removes

Weeks 2 to 4 keep one private SSH key in Vault. That key works until someone
rotates it. The rotation needs a new pair in Vault, a new server that knows the
public half, and a decision about the old key, which Vault can still show.

Here no user key is stored at all. Every run makes its own key pair, Vault signs
the public half for five minutes, and the server trusts that signature.

| | Weeks 2 to 4 | This bonus |
|---|---|---|
| Private key | stored in Vault, the same for every run | made for one run, in memory only |
| What the server knows | the user's public key | the public half of Vault's signing key |
| A new key | `make rotate-keys`, and a new server | every run, and the server stays as it is |
| The old key | readable until its version is destroyed | none. A stolen one stops after five minutes |
| What Ansible may read in Vault | the private key and the sudo password | no secret |

## 2. What happens in one run

```mermaid
sequenceDiagram
  participant O as Operator
  participant A as Ansible
  participant V as Vault
  participant S as Server
  O->>V: one SecretID for "ansible-cert"
  V-->>O: works once, for 10 minutes
  O->>A: make cert-run
  A->>V: AppRole login
  V-->>A: token that may ask for a signature
  A->>A: new key pair, inside the ssh-agent
  A->>V: sign the public half
  V-->>A: certificate: user deploy, 5 minutes, a number
  A->>S: SSH login with key and certificate
  S->>S: Vault's signature? right user? still valid?
  S-->>A: logged in
  A->>V: revoke the token
  A->>A: drop the key
```

The private half goes from `openssl` through a pipe into the `ssh-agent`. It is
never in a file.

## 3. What Vault signs

`scripts/configure-ssh-ca.sh` makes the signing key inside Vault. No request can
read its private half. One role says what may be signed:

| Setting | Value | What it stops |
|---|---|---|
| `allowed_users` | `deploy` | a certificate for `root` or anyone else |
| `max_ttl` | 5 minutes | a key that still works tomorrow |
| `default_extensions` | none, and a request cannot add one | a terminal, and the server as a way into other networks |
| `allowed_user_key_lengths` | EC, 256 bits | any other kind of key |

Vault dates each certificate 30 seconds back, so two clocks that differ a little
still agree. That is why a run shows five and a half minutes.

The run has an identity of its own, `ansible-cert`. Its policy
([`vault/ssh-cert.hcl`](../vault/ssh-cert.hcl)) has three paths: ask for a
signature, look at its own token, give it back.

The server gets two lines that matter, in
[`terraform/cert-server/sshd-vault-ca.conf`](../terraform/cert-server/sshd-vault-ca.conf):
`TrustedUserCAKeys` names the signer, and `AuthorizedKeysFile none` closes the
usual way in.

## 4. The eight checks

`make cert-check` runs them. Five of the eight must be refused:

| Check | Expected |
|---|---|
| 1. What the server stores | no user key, and one signer: the one in Vault |
| 2. A new key, signed by Vault | logged in as `deploy` |
| 3. The same key without the certificate | **refused** |
| 4. A certificate that is past its time | **refused**: expired |
| 5. The same key, signed by someone else | **refused** |
| 6. Vault is asked to sign for `root`, then for one hour | **refused**, both |
| 7. The identity of the run asks for the private key that the four weeks store | **403** |
| 8. The login is looked up in both logs | one number leads from the server to the request in Vault |

Every certificate has a number. The server writes it at each login, and Vault's
audit log has it next to the identity that asked. So the question "who was that?"
has an answer, also on a server where everybody logs in as `deploy`.

## 5. How to run it

`make cert-ca` needs the root token, once. After week 1 that token is still
there. On a finished lab it is revoked, and that is right: `make recover-root`
prints the way to a temporary one. Run `make cert-ca` in its step 4, and give the
token back. From then on the operator is enough:

```bash
make cert-server          # a second server, 127.0.0.1:2223
make cert-run             # one Ansible run with its own signed key
make cert-check           # the eight checks
make cert-down            # remove the second server
```

`./tools/demo.sh bonus` shows the first three, step by step, after the live demo.
It switches the second server on and off again, so the ten steps before it have
the same three containers as the report.

Pictures of these commands, from the computer that runs the lab, are in
[`evidence/`](../evidence/README.md#bonus-ssh-certificates-signed-by-vault).

The operator gets a small extra policy
([`vault/ssh-cert-operator.hcl`](../vault/ssh-cert-operator.hcl)): start a run
and read the signer's public half. `operator-policy` is unchanged, and
`make verify-all` still counts 60 checks.

## 6. Limits

- A certificate cannot be called back. It ends after five minutes, and that is
  the protection. The end counts for new logins: a connection that is already
  open stays open.
- The key to protect is now the signer. It stays inside Vault, but whoever may
  ask for a signature gets in for five minutes. A change of the signer needs a
  period in which the servers trust the old one and the new one. This lab does
  not show it.
- The server's own key is read once through Docker. With many servers, Vault
  would sign those keys too.
- `deploy` has no `sudo` on this server. The first server keeps the sudo password
  from Vault, and this page does not replace it.
