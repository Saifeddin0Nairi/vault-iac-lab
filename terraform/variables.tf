# ══════════════════════════════════════════════════════════════════
# terraform/variables.tf
#
# Two rules, and they are not stylistic:
#   - vault_role_id     may live in a file. It is a stable identifier.
#   - vault_secret_id   may NOT. It arrives through TF_VAR_ and nowhere else.
# ══════════════════════════════════════════════════════════════════

# ── Vault ─────────────────────────────────────────────────────────

variable "vault_addr" {
  description = "Vault API address. Loopback and plaintext — lab only."
  type        = string
  default     = "http://127.0.0.1:8200"
}

variable "vault_role_id" {
  description = <<-EOT
    AppRole RoleID for the "terraform" role.

    Not a secret on its own: it identifies the role, it does not authenticate
    as it. Staged by scripts/configure.sh at ~/.vault-lab/approle/terraform.role_id.
    Safe to put in terraform.tfvars (which is gitignored anyway) or to export
    as TF_VAR_vault_role_id.
  EOT
  type        = string
  nullable    = false

  validation {
    condition     = length(trimspace(var.vault_role_id)) > 0
    error_message = "vault_role_id is empty. Run: source ./scripts/tf-approle-env.sh"
  }
}

variable "vault_secret_id" {
  description = <<-EOT
    AppRole SecretID for the "terraform" role. THIS is the credential.

    Single-use and 10-minute TTL (Phase 1: secret_id_num_uses=1,
    secret_id_ttl=10m). Set it ONLY through the environment:

        source ./scripts/tf-approle-env.sh

    ephemeral = true means Terraform refuses to persist it to state or to a
    plan file even if some future resource tries to reference it.
  EOT
  type        = string
  sensitive   = true
  ephemeral   = true
  nullable    = false
}

variable "vault_kv_mount" {
  description = "Path where the KV v2 engine is mounted (Phase 1: secret/)."
  type        = string
  default     = "secret"
}

variable "vault_db_mount" {
  description = "Path where the database secrets engine is mounted."
  type        = string
  default     = "database"
}

variable "vault_db_role" {
  description = "Database role that mints the dynamic PostgreSQL login."
  type        = string
  default     = "terraform"
}

variable "deploy_pub_secret_name" {
  description = <<-EOT
    KV v2 name of the PUBLIC half of the deploy keypair.

    The private half lives at ssh/deploy and tf-policy denies it. That denial
    is CHECK 4 of verify-phase2.sh and it is expected to stay broken forever.
  EOT
  type        = string
  default     = "ssh/deploy-pub"
}

# ── PostgreSQL ────────────────────────────────────────────────────

variable "postgres_host" {
  description = "Host address Terraform reaches PostgreSQL on, from WSL2."
  type        = string
  default     = "127.0.0.1"
}

variable "postgres_port" {
  description = "Published port from vault/docker-compose.yml. Not 5432, to avoid a collision with a distro-installed PostgreSQL."
  type        = number
  default     = 15432
}

variable "postgres_database" {
  description = "Database the dynamic role connects to."
  type        = string
  default     = "appdb"
}

variable "postgres_app_owner" {
  description = <<-EOT
    Durable, NOLOGIN role that owns everything Terraform creates.

    The dynamic credential is a member of it, so objects it creates survive
    the moment Vault revokes the lease and drops the login.
  EOT
  type        = string
  default     = "app_owner"
}

variable "deploy_schema_name" {
  description = "Schema created with the dynamic credential — the proof the credential works."
  type        = string
  default     = "deploy"
}

# ── Docker ────────────────────────────────────────────────────────

variable "docker_host" {
  description = "Docker endpoint. On WSL2 with Docker Desktop integration this socket is the distro's."
  type        = string
  default     = "unix:///var/run/docker.sock"
}

variable "ssh_target_image" {
  description = <<-EOT
    Image for the SSH target Phase 3 will configure.

    Fixed at the image of August 2026 (digest sha256:96b9a4d3b510...), so
    that every build gets the same host. ":latest" has moved to a newer image since then.
  EOT
  type        = string
  default     = "lscr.io/linuxserver/openssh-server:10.3_p1-r0-ls233"
}

variable "ssh_target_name" {
  description = "Container name for the SSH target."
  type        = string
  default     = "vault-lab-ssh-target"
}

variable "ssh_target_user" {
  description = "Unix user created inside the SSH target, and the account the deploy key authorises."
  type        = string
  default     = "deploy"
}

variable "ssh_target_port" {
  description = "Host port for the SSH target, bound to 127.0.0.1 only."
  type        = number
  default     = 2222
}
