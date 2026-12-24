# ══════════════════════════════════════════════════════════════════
# terraform/main.tf — Phase 2
#
# What this module does, in one line each:
#   1. authenticates to Vault as a machine, with no human in the loop
#   2. reads the PUBLIC deploy key            -> lands in state, harmlessly
#   3. mints a 1h PostgreSQL login            -> never lands in state
#   4. uses that login to create a real schema
#   5. installs the public key on a real SSH host for Phase 3
#
# What it deliberately does NOT do:
#   - configure Vault. Enabling engines and writing policies needs a
#     near-root token; that work lives in scripts/configure-phase2.sh.
#   - read secret/data/ssh/deploy. That is Ansible's private key and
#     tf-policy denies it. See terraform/deny-demo/.
# ══════════════════════════════════════════════════════════════════

# ──────────────────────────────────────────────────────────────────
# 1. Machine-to-machine authentication
# ──────────────────────────────────────────────────────────────────
provider "vault" {
  address = var.vault_addr

  # There is no `auth_login_approle` block in this provider. AppRole goes
  # through the generic, path-based `auth_login` block. If you have seen
  # auth_login_approle in a tutorial, that tutorial is wrong — check the
  # real list yourself:
  #   terraform providers schema -json | jq '.provider_schemas | .. | .auth_login?'
  auth_login {
    path = "auth/approle/login"

    parameters = {
      role_id   = var.vault_role_id
      secret_id = var.vault_secret_id
    }
  }

  # By default the provider immediately calls auth/token/create to wrap the
  # login token in a "limited child token". tf-policy does not grant that
  # path, on purpose: a role that can mint tokens carrying its own policies
  # can outlive its own revocation. Without this line every plan dies with
  #   failed to create limited child token: Error making API request ... 403
  # and the fix people reach for is granting auth/token/create. Don't.
  # The AppRole token already expires in 60 minutes.
  skip_child_token = true
}

# ──────────────────────────────────────────────────────────────────
# 2. The PUBLIC half of the deploy keypair
# ──────────────────────────────────────────────────────────────────
# A data source, NOT an ephemeral resource, and the difference is the whole
# lesson. A data source result is written to terraform.tfstate in cleartext.
# That is acceptable here and only here, because tf-policy hands Terraform
# the half of the keypair that is published to the world by design.
#
# Least privilege is not only about what gets denied. It is about arranging
# the system so the leak you cannot prevent is a leak that does not matter.
data "vault_kv_secret_v2" "deploy_pub" {
  mount = var.vault_kv_mount
  name  = var.deploy_pub_secret_name
}

locals {
  # trimspace guards the classic failure: a stored trailing newline turns
  # PUBLIC_KEY into a two-line environment variable and sshd silently ignores
  # the resulting authorized_keys entry.
  deploy_public_key = trimspace(data.vault_kv_secret_v2.deploy_pub.data["public_key"])
}

# ──────────────────────────────────────────────────────────────────
# 3. The dynamic PostgreSQL credential
# ──────────────────────────────────────────────────────────────────
# Opening this mints a brand-new PostgreSQL role with a 1h lease. Terraform
# closes it when the providers depending on it have finished, and the Vault
# provider revokes the lease on close — so the login is already gone by the
# time `terraform apply` prints "Apply complete". That is the feature.
#
# mount_id is deliberately NOT set. Setting it defers the open until apply,
# and the postgresql provider below needs a live credential during plan in
# order to refresh postgresql_schema. The cost is one extra short-lived
# credential per plan, which is a cost worth paying.
ephemeral "vault_database_secret" "app" {
  mount = var.vault_db_mount
  name  = var.vault_db_role
}

# ──────────────────────────────────────────────────────────────────
# 4. Use it
# ──────────────────────────────────────────────────────────────────
# Provider configuration is one of the few places an ephemeral value may be
# referenced — precisely because provider config is never persisted.
provider "postgresql" {
  scheme   = "postgres"
  host     = var.postgres_host
  port     = var.postgres_port
  database = var.postgres_database

  username = ephemeral.vault_database_secret.app.username
  password = ephemeral.vault_database_secret.app.password

  # LAB ONLY. The published listener has no TLS; it is bound to 127.0.0.1
  # for exactly that reason.
  sslmode = "disable"

  # The dynamic role is not a superuser and never will be. Leaving this at
  # its default makes the provider issue statements that fail with
  # "permission denied to set parameter".
  superuser = false
}

# The proof. This schema is created by a credential that did not exist when
# you started reading this file and will not exist when you finish. It is
# owned by app_owner, not by the dynamic role, so it survives revocation.
resource "postgresql_schema" "deploy" {
  name  = var.deploy_schema_name
  owner = var.postgres_app_owner
}

# ──────────────────────────────────────────────────────────────────
# 5. The host Phase 3 will configure
# ──────────────────────────────────────────────────────────────────
provider "docker" {
  host = var.docker_host
}

resource "docker_image" "ssh_target" {
  name = var.ssh_target_image

  # Don't delete the image on destroy; you will re-apply this lab often.
  keep_locally = true
}

resource "docker_container" "ssh_target" {
  name     = var.ssh_target_name
  image    = docker_image.ssh_target.image_id
  hostname = var.ssh_target_name
  restart  = "unless-stopped"
  must_run = true

  # PUBLIC_KEY is the fetch made real: the key Vault holds becomes the key
  # sshd will accept. Everything in this list lands in terraform.tfstate AND
  # in `docker inspect`, so everything in this list must be non-confidential.
  #
  # This is why USER_PASSWORD is absent. Phase 3 needs a sudo password for
  # ansible_become_password, and the tempting move is to inject it here from
  # Vault. Do not: docker_container has no write-only argument for env, so
  # that password would be written to state and readable by anyone in the
  # docker group. Ansible sets it at configure time instead.
  env = [
    "PUID=1000",
    "PGID=1000",
    "TZ=Etc/UTC",
    "USER_NAME=${var.ssh_target_user}",
    "SUDO_ACCESS=true",
    "PASSWORD_ACCESS=false",
    "PUBLIC_KEY=${local.deploy_public_key}",
  ]

  ports {
    ip       = "127.0.0.1"
    internal = 2222
    external = var.ssh_target_port
  }
}
