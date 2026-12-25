# ══════════════════════════════════════════════════════════════════
# Trusted Secrets Pipeline — task runner
# ══════════════════════════════════════════════════════════════════
SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help
.PHONY: help prereqs up dev bootstrap resume configure verify rotate status logs seal down clean-hooks hooks scan \
        configure2 verify2 verify-all verify-static psql tf-init tf-plan tf-apply tf-destroy tf-deny tf-insecure tf-insecure-clean tf-state tf-leases tf-clean-leases \
        configure3 verify3 ansible-deps ansible-run ansible-check ansible-lookup ansible-deny ansible-leak ansible-leak-clean ansible-agent-stop ansible-facts \
        rotate-plan rotate-keys-vault-only verify4 \
        rotate-keys rotate-keys-plan close-window close-window-yes \
        strand-demo strand-recover strand-status \
        configure-operator operator-probe operator-audit-probe revoke-root revoke-root-yes \
        recover-root incident tf-plan-check \
        cert-ca cert-server cert-run cert-check cert-down

help:  ## Show this help
	@grep -E '^[a-zA-Z0-9_/.-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	 | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-22s\033[0m %s\n", $$1, $$2}'

# ══ Phase 1 ═══════════════════════════════════════════════════════

prereqs:  ## Install jq, curl and the Vault CLI; check Docker (idempotent)
	./scripts/00-install-prereqs.sh

vault/.env:  ## Generate the Postgres superuser password compose needs (auto)
	@bash -c 'source scripts/lib/common.sh && pg_env_init'

up: vault/.env  ## Start Vault + PostgreSQL (persistent; Vault needs unsealing)
	cd vault && docker compose --profile prod up -d

dev: vault/.env  ## Start dev-mode Vault (in-memory, auto-unsealed, root token "root")
	cd vault && docker compose --profile dev up -d

bootstrap: vault/.env  ## init + unseal + authenticate  (then: source ~/.vault-lab/env.sh)
	./scripts/bootstrap.sh

resume: vault/.env  ## Day 2: restart the container and unseal (then source ~/.vault-lab/env.sh)
	./scripts/bootstrap.sh --auto-unseal

configure:  ## KV v2 + secrets + policies + AppRole
	./scripts/configure.sh

verify:  ## Phase 1 checks — the third MUST fail
	./scripts/verify-phase1.sh

# THE ROTATION. Ordered, and it drives the consumer.
#
# What this used to be, and why it changed:
#   ./scripts/configure.sh --rotate      writes NEW secret/db/creds AND
#   ./scripts/configure-phase2.sh        NEW secret/ssh/deploy, repairs deploy-pub
#
# Those two are steps 1 and 2 of a KEY rotation and nothing else. They put a
# new keypair in Vault and never deliver the new PUBLIC half to the host, so
# the next `make ansible-run` fetches a private key the target has never seen
# and fails at SSH AUTH, before sudo is reached. The window in playbook.yml
# covers the become PASSWORD; nothing covers the KEY.
#
# The old recipe is preserved exactly, under rotate-keys-vault-only below.
rotate:  ## THE ROTATION: rotate the become password and drive Ansible through the window
	./scripts/rotate-and-verify.sh

rotate-keys-vault-only:  ## STEPS 1+2 OF A KEY ROTATION ONLY. No host is touched. See docs section 4.
	@echo "This writes a NEW secret/db/creds and a NEW secret/ssh/deploy into Vault."
	@echo "It does NOT install the new public key on vault-lab-ssh-target, so from"
	@echo "the moment it finishes, Ansible cannot log in to that host at all."
	@echo "Delivering the key is what 'make rotate-keys' does. Read docs section 4 first."
	@echo
	./scripts/configure.sh --rotate
	./scripts/configure-phase2.sh
	@echo
	@echo "Vault now holds a keypair no host accepts. Since 4.2 the supported route"
	@echo "is make rotate-keys, which does the three steps below in order and proves each:"
	@echo "    make tf-plan  then  make tf-apply       (this REPLACES the container)"
	@echo "    ssh-keygen -R '[127.0.0.1]:2222' -f ~/.vault-lab/known_hosts"
	@echo "    source ./scripts/ansible-approle-env.sh  then  make ansible-run"

status:  ## Vault seal status
	vault status || true

logs:  ## Tail the Vault server log
	cd vault && docker compose --profile prod logs -f --tail=50 vault

seal:  ## Re-seal Vault. NEEDS ROOT since 4.3 (sys/seal is sudo-protected).
	@echo "sys/seal is a sudo-protected path and operator-policy grants no sudo."
	@echo "As the operator this returns 403. Two ways to get a sealed Vault:"
	@echo "  cd vault && docker compose --profile prod stop vault   # comes back sealed"
	@echo "  make recover-root                                      # the ceremony"
	vault operator seal

down:  ## Destroy containers, volumes and key material
	./scripts/teardown.sh

hooks:  ## Install the pre-commit gates
	pre-commit install --hook-type pre-commit --hook-type pre-push
	pre-commit run --all-files

scan:  ## Scan the whole git history for secrets
	gitleaks git --redact -v .

# ══ Phase 2 ═══════════════════════════════════════════════════════

configure2: vault/.env  ## Postgres + database secrets engine + Phase 2 policy paths
	./scripts/configure-phase2.sh

verify2:  ## Phase 2 checks — CHECK 4 MUST fail
	./scripts/verify-phase2.sh

# ══ Phase 3 ═══════════════════════════════════════════════════════

configure3:  ## secret/ansible/become (operator only) + the Phase 3 policy paths
	./scripts/configure-phase3.sh

ansible-deps:  ## Install community.hashi_vault into ansible/collections/
	cd ansible && ansible-galaxy collection install -r requirements.yml
	cd ansible && ansible-galaxy collection list community.hashi_vault
	@echo
	@echo "hvac was NOT installed by the line above — it is a Python library,"
	@echo "not a Galaxy collection, and it must be importable by the SAME"
	@echo "interpreter that runs ansible-core:"
	@echo "    pipx:  readlink -f ~/.local/bin/ansible   ->   pipx inject <that venv> hvac"
	@echo "    venv:  <venv>/bin/pip install hvac"
	@echo "If it is missing, the first Vault task fails with:"
	@echo "    Failed to import the required Python library (hvac) on ..."

# Every run mints its OWN single-use SecretID and its own throwaway ssh-agent.
# The playbook performs exactly ONE auth/approle/login; sourcing once and
# running the playbook twice fails the second time, by design. Same rule as
# make tf-plan / make tf-apply, for the same reason.
ansible-run:  ## Fetch the sudo password + deploy key from Vault and configure the target
	source ./scripts/ansible-approle-env.sh && cd ansible && ansible-playbook playbook.yml

ansible-check:  ## Dry run. NOTE: vault_login does not log in in check mode, so nothing is fetched.
	source ./scripts/ansible-approle-env.sh && cd ansible && ansible-playbook --check playbook.yml || true
	@echo
	@echo "A --check run cannot prove Phase 3: community.hashi_vault.vault_login"
	@echo "returns an EMPTY token in check mode, so no secret is ever read."

ansible-lookup:  ## The same fetch written with the lookup plugin instead of the module
	source ./scripts/ansible-approle-env.sh && cd ansible && ansible-playbook playbooks/lookup-variant.yml

ansible-deny:  ## MUST FAIL: prove the terraform AppRole cannot read the become password
	@source ./scripts/ansible-approle-env.sh terraform && \
	 if (cd ansible && ansible-playbook playbooks/deny-demo.yml); then \
	   echo "FAIL — the play succeeded. tf-policy is too wide."; exit 1; \
	 else \
	   echo "PASS — denied with 403, as designed."; \
	 fi

ansible-leak:  ## The control group: the SAME fetch with no_log OFF, at -vvv. Prints a live secret.
	@echo "This prints a LIVE sudo password and a LIVE Vault token. Do not screen-share."
	@echo
	source ./scripts/ansible-approle-env.sh && cd ansible && \
	  ANSIBLE_LOG_PATH=ansible.log ansible-playbook -vvv playbooks/leak-demo.yml
	@echo
	@echo "── what landed in ansible/ansible.log, key names only ──"
	@grep -Eo '"(password|password_hash|secret_id)"[[:space:]]*:[[:space:]]*"[^"]+"' ansible/ansible.log 2>/dev/null \
	  | sed -E 's/:.*/: <redacted here, but it is right there in the file>/' | sort -u \
	  || echo "(no match — check that ansible/ansible.log exists)"
	@echo
	@echo "Now:  make ansible-leak-clean"

ansible-leak-clean:  ## Shred the leaky log
	@shred -u ansible/ansible.log 2>/dev/null || rm -f ansible/ansible.log
	@echo "shredded. shred is best-effort on a journalling FS inside a WSL2 VHDX."
	@echo "Rotate what was exposed:  ./scripts/configure-phase3.sh --rotate && make ansible-run"

ansible-agent-stop:  ## Kill the throwaway ssh-agent this shell started
	@if [ -n "$$VAULT_LAB_AGENT_PID" ]; then \
	   SSH_AGENT_PID=$$VAULT_LAB_AGENT_PID ssh-agent -k >/dev/null 2>&1 || true; \
	   echo "killed lab ssh-agent $$VAULT_LAB_AGENT_PID — SSH_AUTH_SOCK in this shell is now stale"; \
	 else \
	   echo "no lab agent in this shell (VAULT_LAB_AGENT_PID is unset)"; \
	 fi

ansible-facts:  ## Show every place an Ansible run can leave a secret on THIS machine
	@echo "── controller ──"
	@printf '  %-34s %s\n' "*.retry in repo:"        "$$(find . -name '*.retry' -not -path './.git/*' 2>/dev/null | wc -l)"
	@printf '  %-34s %s\n' "ansible*.log in repo:"   "$$(find . -maxdepth 2 -name 'ansible*.log' 2>/dev/null | wc -l)"
	@printf '  %-34s %s\n' "~/.ansible/tmp payloads:" "$$(find ~/.ansible/tmp -name 'AnsiballZ_*' 2>/dev/null | wc -l)"
	@printf '  %-34s %s\n' "~/.ansible/cp sockets:"  "$$(find ~/.ansible/cp -type s 2>/dev/null | wc -l)"
	@printf '  %-34s %s\n' "on-disk fact caches:"    "$$(find ~/.ansible -maxdepth 2 -type d -name 'fact_cache*' 2>/dev/null | wc -l)"
	@printf '  %-34s %s\n' "ANSIBLE_LOG_PATH:"       "$${ANSIBLE_LOG_PATH:-<unset, correct>}"
	@printf '  %-34s %s\n' "agent identities:"       "$$(ssh-add -l 2>/dev/null | wc -l)"
	@echo "  every number above should be 0. See docs/threat-model.md rows 21-27."

verify3:  ## Phase 3 checks — CHECK 2 MUST fail
	./scripts/verify-phase3.sh

# == Phase 4 =======================================================
#
# 4.1 rotates secret/ansible/become. The SSH keypair and secret/db/creds
# are 4.2 - see rotate-keys-vault-only above and the EXTENSION POINT block
# in scripts/rotate-and-verify.sh.

rotate-plan:  ## Print the rotation plan and the BEFORE table. Changes nothing.
	./scripts/rotate-and-verify.sh --dry-run

verify4:  ## Phase 4 checks - CHECKs 3 and 6 MUST fail
	./scripts/verify-phase4.sh

# -- 4.2: the SSH keypair -------------------------------------------
#
# READ docs/phase4-rotation.md section 4 BEFORE running rotate-keys. It
# REPLACES vault-lab-ssh-target, because PUBLIC_KEY is an element of
# docker_container.env and env is ForceNew on kreuzwerker/docker. There
# is no in-place path. The replacement destroys /config, python3, the
# hardened sudoers, the deploy password, the Phase 3 stamp and the SSH
# HOST KEYS; step 6 of the script puts every one of them back in one run.
#
# It also rewrites secret/db/creds, because configure.sh --rotate does
# both in one call and has no flag for one.

rotate-keys-plan:  ## Print the KEY rotation plan and the BEFORE table. Changes nothing.
	./scripts/rotate-and-verify.sh --keys --dry-run

rotate-keys:  ## THE KEY ROTATION. REPLACES the target container. Read docs section 4 first.
	./scripts/rotate-and-verify.sh --keys

# -- 4.2: closing the rotation window -------------------------------
#
# Two targets on purpose. The first measures every consumer and prints
# the destroy command; the second actually destroys. `vault kv destroy`
# cannot be undone - undelete only works on a soft delete - so the
# irreversible half needs its own name that you have to type.

close-window:  ## Measure every consumer against version N. Destroys NOTHING.
	./scripts/rotate-and-verify.sh --close-window

close-window-yes:  ## IRREVERSIBLE: destroy version N-1 of the become password.
	./scripts/rotate-and-verify.sh --close-window --yes

# -- 4.2: the host outside the window -------------------------------
#
# strand-demo BREAKS THE LAB ON PURPOSE and the failure it produces is a
# deliverable, not a defect. strand-recover is the out-of-band half only:
# it restarts the container and stops, because break-glass and "automation
# resumes" are two different things and collapsing them hides the lesson.

strand-status:  ## Measure the target against Vault: version, digests, sudoers, stamp.
	./scripts/strand-demo.sh --status

strand-demo:  ## BREAKS THE LAB: strand the target outside the rotation window.
	./scripts/strand-demo.sh --strand

strand-recover:  ## Break-glass only: docker restart. Then re-run make ansible-run.
	./scripts/strand-demo.sh --recover
# == Phase 4.3: the operator identity ==============================
#
# Everything above has run as the bootstrap ROOT token since Phase 1.
# These five targets replace it with a named, scoped, expiring human
# identity and then kill root - IN THAT ORDER, and the order is the
# whole exercise. Read docs/phase4-rotation.md section 8 first.
#
# revoke-root and revoke-root-yes are two targets for the same reason
# close-window and close-window-yes are: the measuring one and the
# irreversible one must not share a name.

configure-operator:  ## Create the operator identity. NEEDS THE ROOT TOKEN.
	./scripts/configure-operator.sh

operator-probe:  ## Print what the operator can and CANNOT do. Read the deny column.
	./scripts/configure-operator.sh --probe

operator-audit-probe:  ## MEASURE whether sys/audit needs sudo on this build. Needs root.
	./scripts/configure-operator.sh --probe-audit

revoke-root:  ## Check the operator works and print what revocation costs. Revokes NOTHING.
	./scripts/configure-operator.sh --revoke-root

revoke-root-yes:  ## KILL the bootstrap root token. Prove the operator FIRST.
	./scripts/configure-operator.sh --revoke-root --yes

recover-root:  ## The 3am ceremony: a new root token from 3 of 5 shares. Prints only.
	./scripts/configure-operator.sh --recovery

incident:  ## The audit log, asked all eight incident questions at once.
	./scripts/incident-response.sh all
	@echo
	@echo "one question at a time, and the two measurements:"
	@echo "    ./scripts/incident-response.sh --help"
	@echo "    ./scripts/incident-response.sh reads secret/data/ansible/become"
	@echo "    ./scripts/incident-response.sh kv-version-probe"


# ══ Bonus: SSH certificates ═══════════════════════════════════════
#
# After the weeks, and beside them: another path in Vault, another identity,
# another server. docs/bonus-ssh-certificates.md explains it.

cert-ca:  ## Bonus: Vault signs SSH keys from now on. NEEDS THE ROOT TOKEN, once.
	./scripts/configure-ssh-ca.sh

cert-server:  ## Bonus: a second server. It stores no user key and trusts Vault's signature
	./scripts/cert-server.sh

cert-run:  ## Bonus: Ansible logs in with a new key that Vault signs for five minutes
	./scripts/cert-run.sh

cert-check:  ## Bonus: eight checks. Five of them MUST be refused
	./scripts/verify-ssh-ca.sh

cert-down:  ## Bonus: remove the second server
	./scripts/cert-server.sh --down

# ══ The gate ══════════════════════════════════════════════════════

verify-all:  ## THE ONE COMMAND: toolchain, repo, runtime, Phases 1-4, git
	./scripts/verify-all.sh

verify-static:  ## Repo checks only — no Docker, no Vault. Run right after merging.
	./scripts/verify-all.sh --static

psql:  ## Open a psql shell in the lab database as the superuser
	cd vault && docker compose --profile prod exec postgres psql -U postgres -d appdb

# Every plan/apply mints its OWN single-use SecretID. Sourcing the helper once
# and running two terraform commands will fail the second one, by design.
tf-init:  ## terraform init for all three root modules (no Vault login needed)
	terraform -chdir=terraform init -upgrade
	terraform -chdir=terraform/insecure-demo init -upgrade
	terraform -chdir=terraform/deny-demo init -upgrade

# PLAN FILE, not `apply -auto-approve`, and that is load-bearing.
# A bare `terraform apply` runs a plan walk AND an apply walk, and the ephemeral
# resource configures its own Vault client on each -> TWO auth/approle/login
# calls -> the second fails with `Code: 400 invalid role or secret ID` because
# Phase 1 set secret_id_num_uses=1. Applying a saved plan skips the plan walk:
# one walk, one login, single-use SecretIDs intact. It is also better practice —
# you apply exactly the plan you reviewed.
tf-plan:  ## Plan the real module into terraform/tfplan
	source ./scripts/tf-approle-env.sh && terraform -chdir=terraform plan -input=false -out=tfplan

tf-apply:  ## Apply the saved plan (run `make tf-plan` first)
	@test -f terraform/tfplan || { echo "no terraform/tfplan — run: make tf-plan"; exit 1; }
	source ./scripts/tf-approle-env.sh && terraform -chdir=terraform apply -input=false tfplan
	@rm -f terraform/tfplan

tf-destroy:  ## Tear down the schema and the SSH target
	source ./scripts/tf-approle-env.sh && terraform -chdir=terraform plan -destroy -input=false -out=tfdestroy
	source ./scripts/tf-approle-env.sh && terraform -chdir=terraform apply -input=false tfdestroy
	@rm -f terraform/tfdestroy

tf-leases:  ## List the dynamic DB credentials Vault is still tracking
	@vault list sys/leases/lookup/database/creds/terraform 2>/dev/null \
	  || echo "no live leases"

tf-clean-leases:  ## Revoke every dynamic DB credential. Run after EVERY plan/apply.
	@echo "Terraform's ephemeral close does NOT revoke the lease — each walk leaks one."
	vault lease revoke -prefix database/creds/terraform
	@sleep 4
	@cd vault && docker compose --profile prod exec -T postgres psql -U postgres -d appdb -tAc \
	  "SELECT count(*) FROM pg_roles WHERE rolname LIKE 'v-approle%'" \
	  | xargs -I{} echo "leftover database logins: {}   (0 is correct)"

# The PLAN file, not the state file. Every non-ephemeral input Terraform
# resolved is in terraform/tfplan in the clear - threat-model row 39 - and
# until 4.3 the only thing standing between it and a commit was .gitignore.
# This is the third layer, and the one that looks INSIDE the artefact.
#
# vault_role_id IS expected here, in the clear. That is the finding, not a
# failure: a RoleID is a low-sensitivity identifier by design and this repo
# stages it on disk deliberately. vault_secret_id must be ABSENT - it is an
# ephemeral input and Terraform never writes it to a plan. If it appears,
# something changed in the provider or in terraform/main.tf, and the right
# response is to rotate it, not to widen this check.
tf-plan-check:  ## Look INSIDE terraform/tfplan. vault_secret_id must be absent.
	@test -f terraform/tfplan || { echo "no terraform/tfplan - run: make tf-plan"; exit 1; }
	@echo "-- inputs Terraform resolved into terraform/tfplan --"
	@terraform -chdir=terraform show -json tfplan \
	  | jq -r '(.variables // {}) | to_entries[] | "  \(.key)"'
	@echo
	@if terraform -chdir=terraform show -json tfplan \
	     | jq -e '(.variables // {}) | has("vault_secret_id")' >/dev/null; then \
	   echo "LEAK - vault_secret_id IS in terraform/tfplan. Rotate it."; exit 1; \
	 else \
	   echo "clean - vault_secret_id is not in the plan file"; \
	   echo "vault_role_id is, in the clear, and that is threat-model row 39."; \
	 fi

tf-state:  ## Grep the real state for anything secret. Must print nothing.
	@grep -Eo '"(password|private_key)"[[:space:]]*:[[:space:]]*"[^"]+"' \
	   terraform/terraform.tfstate 2>/dev/null && echo "LEAK" || echo "clean — no password or private_key in terraform/terraform.tfstate"

tf-deny:  ## MUST FAIL: prove Terraform cannot read the private deploy key
	@source ./scripts/tf-approle-env.sh && \
	 if terraform -chdir=terraform/deny-demo plan -input=false; then \
	   echo "FAIL — the plan succeeded. tf-policy is too wide."; exit 1; \
	 else \
	   echo "PASS — plan denied with 403, as designed."; \
	 fi

tf-insecure:  ## The control group: apply the leaky module, then show the leak
	source ./scripts/tf-approle-env.sh && terraform -chdir=terraform/insecure-demo plan -input=false -out=tfplan
	source ./scripts/tf-approle-env.sh && terraform -chdir=terraform/insecure-demo apply -input=false tfplan
	@rm -f terraform/insecure-demo/tfplan
	@echo
	@echo "── the password Terraform just wrote to disk, key names only ──"
	@grep -Eo '"password"[[:space:]]*:[[:space:]]*"[^"]+"' \
	   terraform/insecure-demo/terraform.tfstate | sed -E 's/:.*/: <redacted, but it is right there>/'

tf-insecure-clean:  ## Shred the leaky state file
	@shred -u terraform/insecure-demo/terraform.tfstate* 2>/dev/null \
	  || rm -f terraform/insecure-demo/terraform.tfstate*
	@echo "shredded. Note that shred is best-effort on a journalling FS inside a WSL2 VHDX."
