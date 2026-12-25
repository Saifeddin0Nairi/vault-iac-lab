# ══════════════════════════════════════════════════════════════════
# terraform/cert-server/main.tf — bonus: a server that trusts a signature.
#
# The server of weeks 2 to 4 receives a user's public key, so a new key means
# a new container. This one receives the public half of Vault's signing key.
# That stays the same from run to run, and no user key is stored here.
#
# Used by scripts/cert-server.sh. It has its own state file and does not know
# the server of the weeks.
# ══════════════════════════════════════════════════════════════════

terraform {
  required_version = ">= 1.11.0"

  required_providers {
    docker = {
      source  = "kreuzwerker/docker"
      version = "3.9.0"
    }
  }
}

variable "ca_public_key" {
  description = "Public half of Vault's SSH signing key (ssh-ca/config/ca). Not a secret."
  type        = string

  validation {
    condition     = startswith(var.ca_public_key, "ssh-ed25519 ")
    error_message = "This is not the signing key. Run: make cert-server"
  }
}

provider "docker" {}

# The same fixed image as the first server.
resource "docker_image" "ssh" {
  name         = "lscr.io/linuxserver/openssh-server:10.3_p1-r0-ls233"
  keep_locally = true
}

resource "docker_container" "cert_target" {
  name     = "vault-lab-cert-target"
  image    = docker_image.ssh.image_id
  hostname = "vault-lab-cert-target"
  restart  = "unless-stopped"
  must_run = true

  # No PUBLIC_KEY, and no sudo: this user can do its own work and nothing else.
  env = [
    "PUID=1000",
    "PGID=1000",
    "TZ=Etc/UTC",
    "USER_NAME=deploy",
    "SUDO_ACCESS=false",
    "PASSWORD_ACCESS=false",
  ]

  upload {
    file    = "/config/sshd/vault-ca.pub"
    content = "${trimspace(var.ca_public_key)}\n"
  }

  upload {
    file    = "/config/sshd/sshd_config.d/10-vault-ca.conf"
    content = file("${path.module}/sshd-vault-ca.conf")
  }

  # Ansible's modules need python3, and the image has none.
  upload {
    file       = "/custom-cont-init.d/10-python"
    content    = "command -v python3 >/dev/null || apk add --no-cache python3\n"
    executable = true
  }

  ports {
    ip       = "127.0.0.1"
    internal = 2222
    external = 2223
  }
}

output "cert_server" {
  description = "Where ansible/inventory/cert.ini points."
  value       = "deploy@127.0.0.1:2223"
}
