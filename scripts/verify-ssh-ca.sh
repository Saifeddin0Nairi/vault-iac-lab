#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
# scripts/verify-ssh-ca.sh — bonus checks for the SSH certificates.
#
#   CHECK 1  the server stores no user key, and trusts one signer -> success
#   CHECK 2  a key that Vault signed opens the server             -> success
#   CHECK 3  the same key without the signature                   -> expect refusal
#   CHECK 4  a signature that is past its time                    -> expect refusal
#   CHECK 5  a signature from another signer                      -> expect refusal
#   CHECK 6  Vault is asked to sign for root, then for an hour    -> expect refusal
#   CHECK 7  the identity of the run asks for a stored secret     -> expect 403
#   CHECK 8  the login on the server is found again in Vault's audit log
#
# CHECKs 3 to 7 MUST FAIL. Exit 0 only if all eight behave as specified.
# Requires: make cert-ca, make cert-server, and the operator (or root) token.
# ══════════════════════════════════════════════════════════════════
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/ssh-cert.sh
source "$SCRIPT_DIR/lib/ssh-cert.sh"

RC=0
pass()  { printf '%s  PASS%s  %s\n' "$C_OK"  "$C_RESET" "$*"; }
fail()  { printf '%s  FAIL%s  %s\n' "$C_ERR" "$C_RESET" "$*"; RC=1; }
show()  { printf '%s\n' "$1" | sed 's/^[[:space:]]*/    /'; }
check() { printf '\n'; hr; printf '  CHECK %s\n' "$*"; hr; }

WORK="$(mktemp -d)"
clean_up() {
  rm -rf "$WORK"
  [[ -z "${SSH_AGENT_PID:-}" ]] || ssh-agent -k >/dev/null 2>&1 || true
}
trap clean_up EXIT
unset SSH_AUTH_SOCK SSH_AGENT_PID

# sign <public key> <user> <time>: what a run asks of Vault, with its own token.
sign() {
  VAULT_TOKEN="$TOKEN" vault write -field=signed_key "$SSH_CA/sign/$CERT_USER" \
    public_key="$1" valid_principals="$2" ttl="$3" 2>&1
}

# login [certificate file]: one SSH login with the key in the agent, no prompt.
login() {
  local -a opt=(-F none -p "$CERT_PORT" -o BatchMode=yes -o ConnectTimeout=5
                -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$LAB_KNOWN_HOSTS")
  (( $# == 0 )) || opt+=(-o "CertificateFile=$1")
  ssh "${opt[@]}" "$CERT_USER@127.0.0.1" 'id -un' 2>&1
}

facts() { ssh-keygen -L -f "$1" | grep -E 'Signing CA|Key ID|Serial|Valid|Extensions' | sed 's/^[[:space:]]*/    /'; }

# refused <what> <answer of ssh>: the server must say no, and ssh must say why.
refused() {
  show "$2"
  if grep -q 'Permission denied' <<<"$2"; then pass "refused: $1"
  else fail "THE LOGIN WAS NOT REFUSED: $1"; fi
}

main() {
  require_cmd vault jq ssh ssh-agent ssh-add ssh-keygen openssl
  require_docker
  require_token
  banner "Bonus — SSH certificates signed by Vault"
  cert_server_running || die "$CERT_HOST is not running. Run:  make cert-server"

  local out signer stored pub cert="$WORK/key-cert.pub" serial
  TOKEN="$(vault write -field=token auth/approle/login \
             role_id="$(cert_role_id)" secret_id="$(cert_secret_id)")" \
    || die "the AppRole '$CERT_ROLE' cannot log in. Run:  make cert-ca"
  eval "$(ssh-agent -s)" >/dev/null

  check "1 — what is stored on the server"
  signer="$(vault read -field=public_key "$SSH_CA/config/ca" | ssh-keygen -lf - | cut -d' ' -f2)"
  stored="$(docker exec "$CERT_HOST" sh -c 'grep -c . /config/.ssh/authorized_keys')"
  out="$(docker exec "$CERT_HOST" cat /config/sshd/vault-ca.pub | ssh-keygen -lf - | cut -d' ' -f2)"
  printf '    keys of users       : %s\n    signer it trusts    : %s\n    signer in Vault     : %s\n' "$stored" "$out" "$signer"
  if [[ "$stored" == 0 && -n "$signer" && "$out" == "$signer" ]]; then
    pass "no user key to rotate, and one signer to trust"
  else
    fail "the server stores a user key, or trusts another signer"
  fi

  check "2 — a new key, signed by Vault"
  pub="$(new_key)" || die "could not make a key in the ssh-agent"
  if out="$(sign "$pub" "$CERT_USER" 5m)"; then
    printf '%s\n' "$out" > "$cert"; facts "$cert"
    serial="$(ssh-keygen -L -f "$cert" | awk '$1 == "Serial:" {print $2}')"
    out="$(login "$cert")"; printf '    ssh says            : %s\n' "$out"
    if [[ "$out" == "$CERT_USER" ]]; then pass "logged in as $CERT_USER with a key that is a second old"
    else fail "the server did not accept the signature"; fi
  else
    show "$out"; fail "Vault did not sign the key"
  fi

  check "3 — the same key without the signature  (MUST FAIL)"
  refused "the key alone opens nothing" "$(login)"

  check "4 — a signature that is past its time  (MUST FAIL)"
  sign "$pub" "$CERT_USER" 1s > "$cert"
  ssh-keygen -L -f "$cert" | grep Valid | sed 's/^[[:space:]]*/    /'
  sleep 2; printf '    now  : %s\n' "$(date +%Y-%m-%dT%H:%M:%S)"
  out="$(login "$cert")"
  docker exec "$CERT_HOST" tail -n 20 /config/logs/openssh/current | grep -o 'Certificate invalid.*' | tail -n 1 | sed 's/^/    the server says: /'
  refused "it was valid for one second" "$out"

  check "5 — the same key, signed by someone else  (MUST FAIL)"
  ssh-keygen -q -t ed25519 -N '' -C "another signer" -f "$WORK/other"
  printf '%s\n' "$pub" > "$WORK/key.pub"
  ssh-keygen -q -s "$WORK/other" -I "vault-approle-forged" -n "$CERT_USER" -V +5m "$WORK/key.pub"
  ssh-keygen -L -f "$cert" | grep -E 'Signing CA|Key ID' | sed 's/^[[:space:]]*/    /'
  refused "the server trusts Vault's signature only" "$(login "$cert")"

  check "6 — asking Vault for more than the role allows  (MUST FAIL)"
  local ask no=0
  for ask in "root 5m" "$CERT_USER 1h"; do
    if out="$(sign "$pub" "${ask% *}" "${ask#* }")"; then fail "VAULT SIGNED IT: user ${ask% *} for ${ask#* }"
    else no=$((no + 1)); printf '    user %-7s for %-3s: %s\n' "${ask% *}" "${ask#* }" "$(grep -E '^\*' <<<"$out" | head -n 1)"; fi
  done
  (( no < 2 )) || pass "refused twice: the user is $CERT_USER and the time is five minutes, whatever the run asks"

  check "7 — the identity of the run asks for the private key in Vault  (MUST FAIL)"
  if out="$(VAULT_TOKEN="$TOKEN" vault read "$VAULT_SSH_PRIV_DATA_PATH" 2>&1)"; then
    fail "LEAST PRIVILEGE IS BROKEN — it read the private key"
  elif grep -q 'permission denied' <<<"$out"; then
    grep -E 'Code|\*' <<<"$out" | sed 's/^/    /'
    pass "denied with 403: this identity can ask for a signature and reads no secret"
  else
    show "$out"; fail "it failed, but not with 'permission denied'"
  fi

  check "8 — who was that? From the server's log to Vault's audit log"
  out="$(cert_server_log 60 | grep 'Accepted publickey' | grep -F "(serial ${serial:-none})" | tail -n 1)"
  printf '    server  : %s\n' "$(sed -E 's/^([0-9-]+ [0-9:]+)[0-9.]* +(Accepted publickey for [a-z]+).*(\(serial [0-9]+\)).*/\1  \2  \3/' <<<"$out")"
  out="$(audit_tail 400 | jq -r --arg n "$(printf '%x' "${serial:-0}")" '
           select(.type == "response" and .request.path == "ssh-ca/sign/deploy" and .response.data.serial_number == $n)
           | "\(.time[0:19] | sub("T"; " "))  signed for \(.request.data.valid_principals), asked by \(.auth.metadata.role_name)  (serial \($n) in hex)"' 2>/dev/null | tail -n 1)"
  printf '    Vault   : %s\n' "$out"
  if [[ "$out" == *"asked by $CERT_ROLE"* ]]; then pass "one number in both logs: every login leads to the run that asked for it"
  else fail "the login could not be traced back to a request in Vault"; fi

  VAULT_TOKEN="$TOKEN" vault token revoke -self >/dev/null 2>&1
  printf '\n'
  if (( RC == 0 )); then banner "SSH CERTIFICATES VERIFIED — no stored key, five minutes, one signer"
  else banner "SSH CERTIFICATES FAILED — see FAIL lines above"; fi
  return "$RC"
}

main "$@"
