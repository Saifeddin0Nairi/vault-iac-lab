#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/lib/github-oidc.sh — who Vault trusts on GitHub. SOURCE this.
# ══════════════════════════════════════════════════════════════════
# shellcheck shell=bash
# Variables here are consumed by the scripts that source this file.
# shellcheck disable=SC2034

GITHUB_ISSUER="${GITHUB_ISSUER:-https://token.actions.githubusercontent.com}"

# Written here on purpose, never read from the job that asks to log in. A copy
# of this repository runs the same workflow, and its own name would be right
# there in the environment.
TRUSTED_REPOSITORY="Saifeddin0Nairi/vault-iac-lab"
TRUSTED_REF="refs/heads/main"

# Not GitHub's default audience, so a token made for another service is refused.
AUDIENCE="vault-iac-lab"

# github_role <ref>: the role as JSON. The claim mappings put the run, the
# commit and the person into every line of Vault's audit log.
github_role() {
  jq -n --arg repo "$TRUSTED_REPOSITORY" --arg ref "$1" --arg aud "$AUDIENCE" '{
    role_type:       "jwt",
    user_claim:      "repository",
    bound_audiences: [$aud],
    bound_claims:    {repository: $repo, ref: $ref},
    claim_mappings:  {run_id: "run_id", sha: "sha", actor: "actor"},
    token_policies:  ["tf-policy"],
    token_ttl:       "10m",
    token_max_ttl:   "10m"
  }'
}

# github_token <audience>: asks GitHub for this job's identity token. GitHub
# sets the two variables only when the job has the id-token: write permission.
github_token() {
  curl -sSf --max-time 20 -G \
      -H @<(printf 'Authorization: Bearer %s' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN") \
      --data-urlencode "audience=$1" "$ACTIONS_ID_TOKEN_REQUEST_URL" \
    | jq -er '.value'
}

# claims <token>: the readable part of a token, without its signature.
claims() {
  local part
  part="$(cut -d. -f2 <<<"$1" | tr '_-' '/+')"
  while (( ${#part} % 4 )); do part+='='; done
  base64 -d <<<"$part"
}

# github_login <role> <token>: exchanges the token for a Vault token. The token
# goes through pipes only, so it never shows up in the process list.
github_login() {
  printf '%s\n' "$2" | jq -nR --arg role "$1" '{role: $role, jwt: input}' \
    | VAULT_TOKEN="" vault write -format=json auth/github/login - 2>&1
}
