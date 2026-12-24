# ══════════════════════════════════════════════════════════════════
# Trusted Secrets Pipeline — task runner
# ══════════════════════════════════════════════════════════════════
SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help
.PHONY: help prereqs up dev bootstrap resume configure verify rotate status logs seal down clean-hooks hooks scan \
        configure2 verify2 verify-all verify-static psql tf-init tf-plan tf-apply tf-destroy tf-deny tf-insecure tf-insecure-clean tf-state tf-leases tf-clean-leases

help:  ## Show this help
	@grep -E '^[a-zA-Z0-9_/.-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	 | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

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

rotate:  ## Write a new version of both secrets, then repair ssh/deploy-pub
	./scripts/configure.sh --rotate
	./scripts/configure-phase2.sh

status:  ## Vault seal status
	vault status || true

logs:  ## Tail the Vault server log
	cd vault && docker compose --profile prod logs -f --tail=50 vault

seal:  ## Re-seal Vault (needs 3 shares to bring it back)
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

# ══ The gate ══════════════════════════════════════════════════════

verify-all:  ## THE ONE COMMAND: toolchain, repo, runtime, Phase 1, Phase 2, git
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
