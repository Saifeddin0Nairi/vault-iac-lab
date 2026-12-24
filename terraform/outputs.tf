# ══════════════════════════════════════════════════════════════════
# terraform/outputs.tf
#
# Outputs are stored in terraform.tfstate. Nothing below is a secret, and
# nothing below is derived from ephemeral.vault_database_secret — putting
# the dynamic username in an output would persist half a credential and
# undo the entire point of the ephemeral block.
# ══════════════════════════════════════════════════════════════════

output "postgres_schema" {
  description = "Schema created using the dynamic credential."
  value       = "${var.postgres_database}.${postgresql_schema.deploy.name}"
}

output "postgres_schema_owner" {
  description = "Durable owner. Not the credential that created it."
  value       = postgresql_schema.deploy.owner
}

output "ssh_target_endpoint" {
  description = "Where Phase 3's Ansible inventory will point."
  value       = "${var.ssh_target_user}@127.0.0.1:${var.ssh_target_port}"
}

output "ssh_target_container" {
  description = "Container name, for docker exec and log inspection."
  value       = docker_container.ssh_target.name
}

output "prove_state_is_clean" {
  description = "Run this after apply. It must print nothing."
  value       = "grep -Eio '\"(password|private_key)\"[[:space:]]*:[[:space:]]*\"[^\"]+\"' terraform.tfstate"
}
