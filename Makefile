# ══════════════════════════════════════════════════════════════════
# Trusted Secrets Pipeline — task runner
# ══════════════════════════════════════════════════════════════════
SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help
.PHONY: help prereqs up dev bootstrap resume configure verify rotate status logs seal down clean-hooks hooks scan

help:  ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
	 | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

prereqs:  ## Install jq, curl and the Vault CLI; check Docker (idempotent)
	./scripts/00-install-prereqs.sh

up:  ## Start the file-backend Vault (persistent, needs unsealing)
	cd vault && docker compose --profile prod up -d

dev:  ## Start dev-mode Vault (in-memory, auto-unsealed, root token "root")
	cd vault && docker compose --profile dev up -d

bootstrap:  ## init + unseal + authenticate  (then: source ~/.vault-lab/env.sh)
	./scripts/bootstrap.sh

resume:  ## Day 2: restart the container and unseal (then source ~/.vault-lab/env.sh)
	./scripts/bootstrap.sh --auto-unseal

configure:  ## KV v2 + secrets + policies + AppRole
	./scripts/configure.sh

verify:  ## Run the 3 checks, including the must-fail cross-read
	./scripts/verify-phase1.sh

rotate:  ## Write a new version of both secrets
	./scripts/configure.sh --rotate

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
