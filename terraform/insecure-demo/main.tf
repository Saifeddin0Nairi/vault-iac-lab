# ══════════════════════════════════════════════════════════════════
# terraform/insecure-demo/main.tf
#
# THIS MODULE IS WRONG ON PURPOSE. It is the control group.
#
# It does what every "Terraform + Vault" blog post does: read a secret with
# a data source. Applying it writes the database password into
# terraform.tfstate in cleartext. Prove it, then destroy the evidence:
#
#   make tf-insecure          apply, then grep the state
#   make tf-insecure-clean    shred the state file
#
# A data source does NOT fix this. `sensitive = true` does not fix this.
# Marking things sensitive only redacts CLI output; state is a plain JSON
# document and Terraform must be able to read back what it wrote.
#
# The real module (terraform/) uses an ephemeral resource instead. Diff the
# two state files — that diff is the deliverable.
# ══════════════════════════════════════════════════════════════════

terraform {
  required_version = ">= 1.11.0"

  required_providers {
    vault = {
      source  = "hashicorp/vault"
      version = "5.11.0"
    }
  }
}

variable "vault_addr" {
  description = "Vault API address."
  type        = string
  default     = "http://127.0.0.1:8200"
}

variable "vault_role_id" {
  description = "AppRole RoleID. Set by scripts/tf-approle-env.sh."
  type        = string
  nullable    = false
}

variable "vault_secret_id" {
  description = "AppRole SecretID. Environment only. Single-use."
  type        = string
  sensitive   = true
  ephemeral   = true
  nullable    = false
}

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

# The leak. tf-policy grants read on secret/data/db/creds, so this succeeds —
# and every field it returns, password included, is persisted.
data "vault_kv_secret_v2" "db" {
  mount = "secret"
  name  = "db/creds"
}

# Guarantees a state file exists even though nothing real is being built.
resource "terraform_data" "state_anchor" {
  input = "phase2-insecure-demo"
}

output "username" {
  description = "Non-secret half, shown so the apply is visibly doing something."
  value       = data.vault_kv_secret_v2.db.data["username"]
  sensitive   = true
}

output "now_grep_the_state" {
  description = "Run this in terraform/insecure-demo/ after apply."
  value       = "jq -r '.resources[] | select(.type==\"vault_kv_secret_v2\") | .instances[].attributes.data' terraform.tfstate"
}
