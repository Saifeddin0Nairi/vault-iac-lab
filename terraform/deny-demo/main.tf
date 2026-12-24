# ══════════════════════════════════════════════════════════════════
# terraform/deny-demo/main.tf
#
# THIS MODULE MUST FAIL. That failure is the Phase 2 deliverable.
#
#   terraform -chdir=terraform/deny-demo plan     -> exit 1, HTTP 403
#
# It asks Vault for secret/data/ssh/deploy — the PRIVATE deploy key, which
# belongs to the ansible AppRole. tf-policy does not list that path and
# Vault is deny-by-default, so the plan dies before it prints a single
# resource. Phase 1 proved the same denial with the vault CLI; this proves
# it inside the tool that would actually be running in a pipeline.
#
# It is a separate root module for one reason: a denial that lives in
# terraform/main.tf would break every legitimate plan forever.
#
# If this module ever SUCCEEDS, stop and fix the policy:
#   vault policy read tf-policy
#   vault read auth/approle/role/terraform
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

# secret/data/ssh/deploy-pub would be allowed. secret/data/ssh/deploy is not.
# One character of difference between "authorised" and "403", which is the
# entire argument for splitting the keypair across two paths.
data "vault_kv_secret_v2" "private_key" {
  mount = "secret"
  name  = "ssh/deploy"
}

output "never_reached" {
  description = "If you ever see this value, least privilege is broken."
  value       = "tf-policy granted read on the ansible private key"

  depends_on = [data.vault_kv_secret_v2.private_key]
}
