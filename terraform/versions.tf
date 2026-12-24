# ══════════════════════════════════════════════════════════════════
# terraform/versions.tf
#
# Pin everything. An unpinned provider is a supply-chain decision you
# did not make. Re-check these before screenshotting anything:
#
#   terraform version
#   terraform providers
# ══════════════════════════════════════════════════════════════════

terraform {
  # 1.10 introduced ephemeral resources and ephemeral input variables, which
  # is what keeps the database credential out of state.
  # 1.11 added write-only arguments, which docs/phase2-terraform-vault.md
  # discusses as the second half of the same toolkit. Require 1.11 so every
  # example in that document is runnable on this machine.
  required_version = ">= 1.11.0"

  required_providers {
    vault = {
      source  = "hashicorp/vault"
      version = "5.11.0"
    }

    # Proves the dynamic credential is a real PostgreSQL login and not a
    # string Terraform fetched and admired.
    postgresql = {
      source  = "cyrilgdn/postgresql"
      version = "1.27.0"
    }

    # Provisions the host the deploy key is installed on — the machine
    # Phase 3's Ansible will connect to.
    docker = {
      source  = "kreuzwerker/docker"
      version = "3.9.0"
    }
  }

  # No backend block, on purpose. The default local backend writes
  # terraform.tfstate into this directory, which is exactly the file the
  # Phase 2 write-up asks you to grep. An encrypted remote backend is
  # mitigation #2 in that document, and #2 is not #1.
}
