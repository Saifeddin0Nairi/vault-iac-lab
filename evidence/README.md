# Evidence

One picture for every command of the lab, week by week, taken on the computer that runs it, on 24 and 25 December 2026.
The commands are those of [`tools/lab.sh`](../tools/lab.sh), in the same order.

- **picture** is the end of the output, with the result. **start** is the first screen, when the output is longer than the window.
- **text** is the full output. After each week it was compared with every live secret of the lab, and
  gitleaks reads it before every commit.
- A row that says *as designed* is a command that must fail at this point.

## The computer

| | What it shows | Output |
|---|---|---|
| 1 | Windows, WSL 2 and Docker Desktop | [picture](screens/setup-01-windows.png) |
| 2 | Ubuntu: the Linux user, no swap (a secret must not reach the disk that way), memory and disk | [picture](screens/setup-02-ubuntu.png) |
| 3 | The tools and their versions | [picture](screens/setup-03-tools.png) |
| 4 | Docker inside Ubuntu, and the three images of the lab | [picture](screens/setup-04-docker.png) |
| 5 | The download sites that the lab needs, all reachable | [picture](screens/setup-05-network.png) |

## The figures of the report

The screenshots of [the internship report](../report/Rapport_Summer_internship_2026.pdf), taken again on this computer.

**Figure 4.1.** The tools on the machine that runs the lab

![Figure 4.1: The tools on the machine that runs the lab](screens/figure-4.1.png)

**Figure 4.2.** The containers of the lab in Docker Desktop

![Figure 4.2: The containers of the lab in Docker Desktop](screens/figure-4.2.png)

**Figure 4.4.** Week 1: `configure.sh` fills Vault

![Figure 4.4: Week 1: configure.sh fills Vault](screens/figure-4.4.png)

**Figure 4.5.** Week 1: `verify-phase1.sh`, with the check that must be refused

![Figure 4.5: Week 1: verify-phase1.sh, with the check that must be refused](screens/figure-4.5.png)

**Figure 4.6.** Week 2: nothing secret in the state file, and the plan

![Figure 4.6: Week 2: nothing secret in the state file, and the plan](screens/figure-4.6.png)

**Figure 4.7.** Week 4: Docker Desktop before and after the new SSH key: a new container, the same image

![Figure 4.7: Week 4: Docker Desktop before and after the new SSH key: a new container, the same image](screens/figure-4.7.png)

**Between the two pictures.** `make rotate-keys` gives the server its new key

![Between the two pictures: make rotate-keys gives the server its new key](screens/figure-4.7-rotation.png)

**Figure 4.8.** Week 4: the final gate, 60 checks passed

![Figure 4.8: Week 4: the final gate, 60 checks passed](screens/figure-4.8.png)

## Week 1: Vault, policies and AppRole

Version: [`phase1-working`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/be373255fc52e52fca2742c400fee2a9a64b39d0)

| | Command | What it shows | Result | Output |
|---|---|---|---|---|
| 1 | `make scan` | gitleaks reads the whole history. No secret found. | no leaks found | [picture](week1/01-secret-scan.png) · [text](week1/01-secret-scan.txt) |
| 2 | `make hooks` | The checks that run before every commit, on all files. | passed | [picture](week1/02-commit-hooks.png) · [text](week1/02-commit-hooks.txt) |
| 3 | `./scripts/bootstrap.sh --auto-unseal` | Vault starts, is initialised with 5 key shares, and 3 of them unseal it. | unsealed | [start](week1/03-bootstrap-start.png) · [picture](week1/03-bootstrap.png) · [text](week1/03-bootstrap.txt) |
| 4 | `make configure` | KV v2, the secrets, the policies and the AppRole logins. | passed | [picture](week1/04-configure.png) · [text](week1/04-configure.txt) |
| 5 | `make configure` | The same command again. What exists already is kept. | passed | [picture](week1/05-configure-again.png) · [text](week1/05-configure-again.txt) |
| 6 | `make verify` | The checks of week 1. The third one must be refused by Vault, and is. | PHASE 1 VERIFIED | [start](week1/06-verify-phase1-start.png) · [picture](week1/06-verify-phase1.png) · [text](week1/06-verify-phase1.txt) |

## Week 2: Terraform logs in to Vault

Version: [`phase2-rev3`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/10797d06ce09708b32de431904370ab0bc95e30c)

| | Command | What it shows | Result | Output |
|---|---|---|---|---|
| 1 | `make scan` | gitleaks reads the whole history. No secret found. | no leaks found | [picture](week2/01-secret-scan.png) · [text](week2/01-secret-scan.txt) |
| 2 | `make tf-init` | Terraform installs the providers pinned in the lock files. | passed | [start](week2/02-terraform-init-start.png) · [picture](week2/02-terraform-init.png) · [text](week2/02-terraform-init.txt) |
| 3 | `git diff --exit-code --stat -- '*.terraform.lock.hcl'` | The lock files did not change: same provider versions. | passed | [picture](week2/03-lock-files.png) · [text](week2/03-lock-files.txt) |
| 4 | `make hooks` | The checks that run before every commit, on all files. | passed | [picture](week2/04-commit-hooks.png) · [text](week2/04-commit-hooks.txt) |
| 5 | `make verify-static` | The checks that need no running Vault. | passed | [start](week2/05-verify-static-start.png) · [picture](week2/05-verify-static.png) · [text](week2/05-verify-static.txt) |
| 6 | `make configure2` | PostgreSQL and the database engine: Vault can create one-hour database logins. | passed | [start](week2/06-configure-phase2-start.png) · [picture](week2/06-configure-phase2.png) · [text](week2/06-configure-phase2.txt) |
| 7 | `make tf-init` | Terraform installs the providers pinned in the lock files. | passed | [start](week2/07-terraform-init-start.png) · [picture](week2/07-terraform-init.png) · [text](week2/07-terraform-init.txt) |
| 8 | `make tf-deny` | Terraform asks for the private SSH key. Vault answers 403. | PASS | [picture](week2/08-deny-demo.png) · [text](week2/08-deny-demo.txt) |
| 9 | `make tf-insecure` | The wrong way, on purpose: the password ends in Terraform's state file. The output hides the value. | it is right there | [start](week2/09-insecure-demo-start.png) · [picture](week2/09-insecure-demo.png) · [text](week2/09-insecure-demo.txt) |
| 10 | `make tf-insecure-clean` | The state file of that demo is shredded. | passed | [picture](week2/10-insecure-clean.png) · [text](week2/10-insecure-clean.txt) |
| 11 | `make tf-plan` | The plan of the real module, with credentials that exist only during the run. | passed | [start](week2/11-terraform-plan-start.png) · [picture](week2/11-terraform-plan.png) · [text](week2/11-terraform-plan.txt) |
| 12 | `make tf-apply` | The saved plan creates the database schema and the SSH server. | passed | [picture](week2/12-terraform-apply.png) · [text](week2/12-terraform-apply.txt) |
| 13 | `make tf-state` | A search for secrets in the real state file finds nothing. | clean | [picture](week2/13-state-file.png) · [text](week2/13-state-file.txt) |
| 14 | `make tf-clean-leases` | The database logins that Terraform used are revoked. | leftover database logins: 0 | [picture](week2/14-database-logins.png) · [text](week2/14-database-logins.txt) |
| 15 | `make verify2` | The checks of week 2. One must be refused, and is. | PHASE 2 VERIFIED | [start](week2/15-verify-phase2-start.png) · [picture](week2/15-verify-phase2.png) · [text](week2/15-verify-phase2.txt) |
| 16 | `make verify-all` | Every check of the project so far, with one command. | 49 passed 0 failed 0 skipped | [start](week2/16-verify-all-start.png) · [picture](week2/16-verify-all.png) · [text](week2/16-verify-all.txt) |

## Week 3: Ansible reads the sudo password from Vault

Version: [`phase3-verified`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/35c2d1d1bb9906335543abbac0b8bddf17bbd5ea)

| | Command | What it shows | Result | Output |
|---|---|---|---|---|
| 1 | `make scan` | gitleaks reads the whole history. No secret found. | no leaks found | [picture](week3/01-secret-scan.png) · [text](week3/01-secret-scan.txt) |
| 2 | `make tf-init` | Terraform installs the providers pinned in the lock files. | passed | [start](week3/02-terraform-init-start.png) · [picture](week3/02-terraform-init.png) · [text](week3/02-terraform-init.txt) |
| 3 | `git diff --exit-code --stat -- '*.terraform.lock.hcl'` | The lock files did not change: same provider versions. | passed | [picture](week3/03-lock-files.png) · [text](week3/03-lock-files.txt) |
| 4 | `make ansible-deps` | Ansible installs the pinned Vault collection. | passed | [picture](week3/04-ansible-deps.png) · [text](week3/04-ansible-deps.txt) |
| 5 | `make hooks` | The checks that run before every commit, on all files. | passed | [picture](week3/05-commit-hooks.png) · [text](week3/05-commit-hooks.txt) |
| 6 | `make verify-static` | The checks that need no running Vault. | passed | [start](week3/06-verify-static-start.png) · [picture](week3/06-verify-static.png) · [text](week3/06-verify-static.txt) |
| 7 | `make configure3` | The sudo password of the server is created in Vault. | passed | [picture](week3/07-configure-phase3.png) · [text](week3/07-configure-phase3.txt) |
| 8 | `make ansible-deps` | Ansible installs the pinned Vault collection. | passed | [picture](week3/08-ansible-deps.png) · [text](week3/08-ansible-deps.txt) |
| 9 | `make ansible-run` | Ansible reads the sudo password and the SSH key from Vault and configures the server. | passed | [start](week3/09-ansible-run-start.png) · [picture](week3/09-ansible-run.png) · [text](week3/09-ansible-run.txt) |
| 10 | `make ansible-lookup` | The same read, written with the lookup plugin. | passed | [picture](week3/10-ansible-lookup.png) · [text](week3/10-ansible-lookup.txt) |
| 11 | `make ansible-deny` | Terraform's identity asks for the sudo password. Vault answers 403. | PASS | [picture](week3/11-ansible-deny.png) · [text](week3/11-ansible-deny.txt) |
| 12 | `./scripts/configure-phase3.sh --rotate` | A new sudo password in Vault. The server still has the old one. | passed | [picture](week3/12-new-password.png) · [text](week3/12-new-password.txt) |
| 13 | `make ansible-run` | The same playbook moves the server to the new password. | passed | [start](week3/13-ansible-again-start.png) · [picture](week3/13-ansible-again.png) · [text](week3/13-ansible-again.txt) |
| 14 | `make verify3` | The checks of week 3. One must be refused, and is. | PHASE 3 VERIFIED | [start](week3/14-verify-phase3-start.png) · [picture](week3/14-verify-phase3.png) · [text](week3/14-verify-phase3.txt) |
| 15 | `make verify-all` | Every check of the project so far, with one command. | 58 passed 0 failed 0 skipped | [start](week3/15-verify-all-start.png) · [picture](week3/15-verify-all.png) · [text](week3/15-verify-all.txt) |

## Week 4.1: a new sudo password, the same code

Version: [`phase4.1-verified`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/622f392208606bc7c837892aecec5292b011b6be)

| | Command | What it shows | Result | Output |
|---|---|---|---|---|
| 1 | `make rotate-plan` | What the rotation will do. Nothing changes yet. | passed | [start](week4.1/01-rotate-plan-start.png) · [picture](week4.1/01-rotate-plan.png) · [text](week4.1/01-rotate-plan.txt) |
| 2 | `make rotate` | The rotation: a new password in Vault, the server follows, the old one stops working. | passed | [start](week4.1/02-rotate-start.png) · [picture](week4.1/02-rotate.png) · [text](week4.1/02-rotate.txt) |
| 3 | `git diff --exit-code --stat HEAD` | Git shows no changed file: the rotation did not touch the code. | passed | [picture](week4.1/03-code-unchanged.png) · [text](week4.1/03-code-unchanged.txt) |
| 4 | `make verify4` | The checks of week 4. Some must be refused, and are. | passed | [start](week4.1/04-verify-phase4-start.png) · [picture](week4.1/04-verify-phase4.png) · [text](week4.1/04-verify-phase4.txt) |
| 5 | `make verify-all` | Every check of the project so far, with one command. | 59 passed 0 failed 0 skipped | [start](week4.1/05-verify-all-start.png) · [picture](week4.1/05-verify-all.png) · [text](week4.1/05-verify-all.txt) |

## Week 4.2: a new SSH key, and a server left behind

Version: [`phase4.2-verified`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/c9caa7f84e4c2385a8dcf695df666b8ccd42147a)

| | Command | What it shows | Result | Output |
|---|---|---|---|---|
| 1 | `make rotate-keys-plan` | What the change of the SSH key will do. Nothing changes yet. | passed | [start](week4.2/01-rotate-keys-plan-start.png) · [picture](week4.2/01-rotate-keys-plan.png) · [text](week4.2/01-rotate-keys-plan.txt) |
| 2 | `make rotate-keys` | A new SSH key pair. Terraform replaces the server and Ansible configures it. | passed | [start](week4.2/02-rotate-keys-start.png) · [picture](week4.2/02-rotate-keys.png) · [text](week4.2/02-rotate-keys.txt) |
| 3 | `git diff --exit-code --stat HEAD` | Git shows no changed file: the rotation did not touch the code. | passed | [picture](week4.2/03-code-unchanged.png) · [text](week4.2/03-code-unchanged.txt) |
| 4 | `make close-window` | Checks that no server still uses the previous password. Destroys nothing. | passed | [start](week4.2/04-close-window-start.png) · [picture](week4.2/04-close-window.png) · [text](week4.2/04-close-window.txt) |
| 5 | `make close-window-yes` | The previous version of the password is destroyed. | passed | [start](week4.2/05-close-window-yes-start.png) · [picture](week4.2/05-close-window-yes.png) · [text](week4.2/05-close-window-yes.txt) |
| 6 | `make strand-demo` | A server that missed the rotations, on purpose. | passed | [picture](week4.2/06-strand-demo.png) · [text](week4.2/06-strand-demo.txt) |
| 7 | `make ansible-run` | Neither password opens sudo. The playbook stops and says how to recover. | refused, as designed | [start](week4.2/07-ansible-stranded-start.png) · [picture](week4.2/07-ansible-stranded.png) · [text](week4.2/07-ansible-stranded.txt) |
| 8 | `make strand-recover` | The way back in: a restart of the server. | passed | [start](week4.2/08-strand-recover-start.png) · [picture](week4.2/08-strand-recover.png) · [text](week4.2/08-strand-recover.txt) |
| 9 | `make ansible-run` | Ansible reads the sudo password and the SSH key from Vault and configures the server. | passed | [start](week4.2/09-ansible-run-start.png) · [picture](week4.2/09-ansible-run.png) · [text](week4.2/09-ansible-run.txt) |
| 10 | `make rotate` | One more rotation, from a healthy state. | passed | [start](week4.2/10-rotate-again-start.png) · [picture](week4.2/10-rotate-again.png) · [text](week4.2/10-rotate-again.txt) |
| 11 | `make verify-all` | Every check of the project so far, with one command. | 59 passed 0 failed 0 skipped | [start](week4.2/11-verify-all-start.png) · [picture](week4.2/11-verify-all.png) · [text](week4.2/11-verify-all.txt) |

## Week 4.3: a named operator, and no more root token

Version: [`phase4.3-verified`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/9e4b775ef1775e7805d5b8da98661af544c25881)

| | Command | What it shows | Result | Output |
|---|---|---|---|---|
| 1 | `make configure-operator` | A named operator with a password and a policy, instead of the root token. | passed | [start](week4.3/01-configure-operator-start.png) · [picture](week4.3/01-configure-operator.png) · [text](week4.3/01-configure-operator.txt) |
| 2 | `make operator-audit-probe` | A measurement: Vault protects the list of audit devices, so reading it needs sudo. | passed | [start](week4.3/02-operator-audit-probe-start.png) · [picture](week4.3/02-operator-audit-probe.png) · [text](week4.3/02-operator-audit-probe.txt) |
| 3 | `source ./scripts/operator-env.sh` | The operator logs in. The password is typed at a hidden prompt. | passed | [picture](week4.3/03-operator-login.png) · [text](week4.3/03-operator-login.txt) |
| 4 | `make operator-probe` | What the operator may do, and what Vault refuses. | passed | [start](week4.3/04-operator-probe-start.png) · [picture](week4.3/04-operator-probe.png) · [text](week4.3/04-operator-probe.txt) |
| 5 | `make configure` | Week 1 again, now as the operator. | passed | [picture](week4.3/05-as-operator-configure.png) · [text](week4.3/05-as-operator-configure.txt) |
| 6 | `make configure2` | Week 2 again, as the operator. | passed | [start](week4.3/06-as-operator-configure-phase2-start.png) · [picture](week4.3/06-as-operator-configure-phase2.png) · [text](week4.3/06-as-operator-configure-phase2.txt) |
| 7 | `make configure3` | Week 3 again, as the operator. | passed | [picture](week4.3/07-as-operator-configure-phase3.png) · [text](week4.3/07-as-operator-configure-phase3.txt) |
| 8 | `make rotate-keys-plan` | The plan of the key change, as the operator. | passed | [start](week4.3/08-as-operator-rotate-keys-plan-start.png) · [picture](week4.3/08-as-operator-rotate-keys-plan.png) · [text](week4.3/08-as-operator-rotate-keys-plan.txt) |
| 9 | `make close-window` | The measurement before the old password is destroyed, as the operator. | passed | [start](week4.3/09-as-operator-close-window-start.png) · [picture](week4.3/09-as-operator-close-window.png) · [text](week4.3/09-as-operator-close-window.txt) |
| 10 | `make rotate` | A full rotation, as the operator. | passed | [start](week4.3/10-as-operator-rotate-start.png) · [picture](week4.3/10-as-operator-rotate.png) · [text](week4.3/10-as-operator-rotate.txt) |
| 11 | `make verify-all` | One check is red on purpose: the root token still works. The next three steps remove it. | 59 passed, 1 failed, as designed | [start](week4.3/11-verify-all-start.png) · [picture](week4.3/11-verify-all.png) · [text](week4.3/11-verify-all.txt) |
| 12 | `make resume` | The root token once more, for its last task. | passed | [start](week4.3/12-back-to-root-start.png) · [picture](week4.3/12-back-to-root.png) · [text](week4.3/12-back-to-root.txt) |
| 13 | `make revoke-root` | Checks that the operator works, and says what the revocation costs. Revokes nothing. | passed | [start](week4.3/13-revoke-root-start.png) · [picture](week4.3/13-revoke-root.png) · [text](week4.3/13-revoke-root.txt) |
| 14 | `make revoke-root-yes` | The root token is revoked. | passed | [start](week4.3/14-revoke-root-yes-start.png) · [picture](week4.3/14-revoke-root-yes.png) · [text](week4.3/14-revoke-root-yes.txt) |
| 15 | `source ./scripts/operator-env.sh` | The operator logs in. The password is typed at a hidden prompt. | passed | [picture](week4.3/15-operator-login.png) · [text](week4.3/15-operator-login.txt) |
| 16 | `make verify4` | The checks of week 4. Some must be refused, and are. | passed | [start](week4.3/16-verify-phase4-start.png) · [picture](week4.3/16-verify-phase4.png) · [text](week4.3/16-verify-phase4.txt) |
| 17 | `make resume` | After a restart, Vault opens without a root token. | passed | [start](week4.3/17-resume-start.png) · [picture](week4.3/17-resume.png) · [text](week4.3/17-resume.txt) |
| 18 | `source ./scripts/operator-env.sh` | The operator logs in. The password is typed at a hidden prompt. | passed | [picture](week4.3/18-operator-login.png) · [text](week4.3/18-operator-login.txt) |
| 19 | `vault audit list` | The operator may not list the audit devices: permission denied. | refused, as designed | [picture](week4.3/19-audit-list.png) · [text](week4.3/19-audit-list.txt) |
| 20 | `make incident` | The audit log answers the questions of an incident: who read what, and who was refused. | passed | [start](week4.3/20-incident-start.png) · [picture](week4.3/20-incident.png) · [text](week4.3/20-incident.txt) |
| 21 | `./scripts/incident-response.sh kv-version-probe` | A measurement: can the audit log show which version of a secret was read? | passed | [start](week4.3/21-version-probe-start.png) · [picture](week4.3/21-version-probe.png) · [text](week4.3/21-version-probe.txt) |
| 22 | `git diff --exit-code --stat HEAD` | Git shows no changed file: the rotation did not touch the code. | passed | [picture](week4.3/22-code-unchanged.png) · [text](week4.3/22-code-unchanged.txt) |
| 23 | `make verify-all` | Every check of the project. The root token is dead, so the last red check is green too. | 60 passed 0 failed 0 skipped | [start](week4.3/23-verify-all-start.png) · [picture](week4.3/23-verify-all.png) · [text](week4.3/23-verify-all.txt) |

## The live demo

The ten steps of [`tools/demo.sh`](../tools/demo.sh), on the final version.

| Step | Command | What the demo says about it | Output |
|---|---|---|---|
| 1 | `make status` | Vault is open. After a restart it takes three of the five key shares | [picture](demo/01-step1-make-status.png) · [text](demo/01-step1-make-status.txt) |
| 1 | `docker ps --format table {{.Names}}\t{{.Image}}\t{{.Ports}}` | three containers, reachable from this machine only (127.0.0.1) | [picture](demo/02-step1-docker-ps-format-table-names-t-image-t-p.png) · [text](demo/02-step1-docker-ps-format-table-names-t-image-t-p.txt) |
| 2 | `make tf-insecure` | the usual way: the password is now in a file on the disk | [start](demo/03-step2-make-tf-insecure-start.png) · [picture](demo/03-step2-make-tf-insecure.png) · [text](demo/03-step2-make-tf-insecure.txt) |
| 2 | `make tf-insecure-clean` | that file is gone again | [picture](demo/04-step2-make-tf-insecure-clean.png) · [text](demo/04-step2-make-tf-insecure-clean.txt) |
| 3 | `make tf-plan` | Vault made a database login for this one run, and Terraform kept no copy | [start](demo/05-step3-make-tf-plan-start.png) · [picture](demo/05-step3-make-tf-plan.png) · [text](demo/05-step3-make-tf-plan.txt) |
| 3 | `make tf-apply` | the same for the apply, with a second login | [picture](demo/06-step3-make-tf-apply.png) · [text](demo/06-step3-make-tf-apply.txt) |
| 3 | `make tf-state` | no password and no private key in the state file | [picture](demo/07-step3-make-tf-state.png) · [text](demo/07-step3-make-tf-state.txt) |
| 3 | `docker exec vault-lab-postgres psql -U postgres -d appdb -c SELECT rolname, rolvaliduntil FROM pg_roles WHERE rolname LIKE 'v-approle%' ORDER BY 2 DESC LIMIT 2` | Vault created these two logins for the two commands above. They stop working after one hour | [picture](demo/08-step3-docker-exec-vault-lab-postgres-psql-u-po.png) · [text](demo/08-step3-docker-exec-vault-lab-postgres-psql-u-po.txt) |
| 4 | `make tf-deny` | Vault refuses: Terraform's policy does not contain this path | [start](demo/09-step4-make-tf-deny-start.png) · [picture](demo/09-step4-make-tf-deny.png) · [text](demo/09-step4-make-tf-deny.txt) |
| 5 | `make ansible-run` | one login, two secrets, nothing left on this machine | [start](demo/10-step5-make-ansible-run-start.png) · [picture](demo/10-step5-make-ansible-run.png) · [text](demo/10-step5-make-ansible-run.txt) |
| 6 | `make rotate` | Vault and the server moved to the new password | [start](demo/11-step6-make-rotate-start.png) · [picture](demo/11-step6-make-rotate.png) · [text](demo/11-step6-make-rotate.txt) |
| 6 | `git status --short --branch` | not one file of the project changed | [picture](demo/12-step6-git-status-short-branch.png) · [text](demo/12-step6-git-status-short-branch.txt) |
| 7 | `make strand-demo` | this server now has a password that Vault does not know | [start](demo/13-step7-make-strand-demo-start.png) · [picture](demo/13-step7-make-strand-demo.png) · [text](demo/13-step7-make-strand-demo.txt) |
| 7 | `make ansible-run` | the run stops and says how to recover. It does not guess. | [start](demo/14-step7-make-ansible-run-start.png) · [picture](demo/14-step7-make-ansible-run.png) · [text](demo/14-step7-make-ansible-run.txt) |
| 7 | `make strand-recover` | a restart opens the server again, without the lost password | [start](demo/15-step7-make-strand-recover-start.png) · [picture](demo/15-step7-make-strand-recover.png) · [text](demo/15-step7-make-strand-recover.txt) |
| 7 | `make ansible-run` | the server is back on the current password | [start](demo/16-step7-make-ansible-run-start.png) · [picture](demo/16-step7-make-ansible-run.png) · [text](demo/16-step7-make-ansible-run.txt) |
| 8 | `./scripts/incident-response.sh --lines 250 reads secret/data/ansible/become` | who read the sudo password, and when. The log never holds the password itself | [start](demo/17-step8-scripts-incident-response-sh-lines-250-start.png) · [picture](demo/17-step8-scripts-incident-response-sh-lines-250.png) · [text](demo/17-step8-scripts-incident-response-sh-lines-250.txt) |
| 8 | `./scripts/incident-response.sh --lines 250 denials` | the refused requests are there too, with the one of step 4 | [picture](demo/18-step8-scripts-incident-response-sh-lines-250.png) · [text](demo/18-step8-scripts-incident-response-sh-lines-250.txt) |
| 9 | `git commit -m add my notes` | the commit is blocked before the token enters the history | [start](demo/19-step9-git-commit-m-add-my-notes-start.png) · [picture](demo/19-step9-git-commit-m-add-my-notes.png) · [text](demo/19-step9-git-commit-m-add-my-notes.txt) |
| 10 | `make verify-all` | every phase verified again, the refusals included | [start](demo/20-step10-make-verify-all-start.png) · [picture](demo/20-step10-make-verify-all.png) · [text](demo/20-step10-make-verify-all.txt) |

## Bonus: SSH certificates signed by Vault

Version: [`5904baa`](https://github.com/Saifeddin0Nairi/vault-iac-lab/tree/5904baa389a6a07bfb6ccac6791682a3a8c6daa9), on the finished lab. The root token was
already revoked, so a temporary one was made for the first two commands and revoked right after them. That
part has no picture, because its output holds secret values.

| | Command | What it shows | Result | Output |
|---|---|---|---|---|
| 1 | `make cert-ca` | Vault gets a signing key for SSH, and one role: the user deploy, for five minutes. The only step that needs the root token. | passed | [picture](bonus-ssh-certificates/01-cert-ca.png) · [text](bonus-ssh-certificates/01-cert-ca.txt) |
| 2 | `make cert-ca` | The same command again. What exists already is kept. | passed | [picture](bonus-ssh-certificates/02-cert-ca-again.png) · [text](bonus-ssh-certificates/02-cert-ca-again.txt) |
| 3 | `make cert-server` | Terraform makes a second server. It stores no user key, only the public half of Vault's signing key. | passed | [start](bonus-ssh-certificates/03-cert-server-start.png) · [picture](bonus-ssh-certificates/03-cert-server.png) · [text](bonus-ssh-certificates/03-cert-server.txt) |
| 4 | `make cert-run` | One Ansible run: a new key, Vault's signature, the login, and nothing left behind. | Vault token : revoked | [start](bonus-ssh-certificates/04-cert-run-start.png) · [picture](bonus-ssh-certificates/04-cert-run.png) · [text](bonus-ssh-certificates/04-cert-run.txt) |
| 5 | `make cert-run` | Another key with another number. The code and the server stayed the same. | Vault token : revoked | [start](bonus-ssh-certificates/05-cert-run-again-start.png) · [picture](bonus-ssh-certificates/05-cert-run-again.png) · [text](bonus-ssh-certificates/05-cert-run-again.txt) |
| 6 | `make cert-check` | Eight checks. Five of them must be refused, and are. | SSH CERTIFICATES VERIFIED | [start](bonus-ssh-certificates/06-cert-check-start.png) · [picture](bonus-ssh-certificates/06-cert-check.png) · [text](bonus-ssh-certificates/06-cert-check.txt) |
| 7 | `git diff --exit-code --stat HEAD` | Git shows no changed file. | passed | [picture](bonus-ssh-certificates/07-code-unchanged.png) · [text](bonus-ssh-certificates/07-code-unchanged.txt) |
