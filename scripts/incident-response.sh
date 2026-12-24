#!/usr/bin/env bash
# ==================================================================
# scripts/incident-response.sh                             PHASE 4.3
#
# The audit log, asked the questions you ask at 3am. Every query below
# runs against /vault/logs/audit.log inside the vault container, through
# the same audit_tail() helper the verify scripts use.
#
#   ./scripts/incident-response.sh reads secret/data/ansible/become
#   ./scripts/incident-response.sh denials
#   ./scripts/incident-response.sh logins
#   ./scripts/incident-response.sh mints
#   ./scripts/incident-response.sh policy-writes
#   ./scripts/incident-response.sh rotations
#   ./scripts/incident-response.sh destroys
#   ./scripts/incident-response.sh db-creds
#   ./scripts/incident-response.sh all
#   ./scripts/incident-response.sh kv-version-probe
#   ./scripts/incident-response.sh hash-candidate <value>
#   ./scripts/incident-response.sh --lines 8000 all
#
# ── TWO RULES THAT ARE IN EVERY QUERY, BECAUSE BOTH HAVE BITTEN ────
#
# 1. A query that answers "what HAPPENED" must EXCLUDE errors.
#    Phase 4.1 shipped one that did not, and it listed a REFUSED write
#    as a completed rotation. The form is
#
#        and ((.error // "") == "")
#
#    and NOT `and (.error | not)`. In jq only null and false are falsy,
#    so an empty string is TRUTHY and `| not` on it is false - a
#    successful record with .error == "" gets dropped, and the query
#    fails CLOSED while looking like it worked. `(.error // "") == ""`
#    treats both null and "" as success, which is what the log means.
#
#    "What was ATTEMPTED" is a different question. `denials` answers it,
#    and the two are meant to be read as a pair.
#
# 2. audit_tail reads a TAIL. Every count printed here is a LOWER BOUND
#    and it SHRINKS as the log grows - the wrong direction to be wrong
#    in. On 2026-08-24 the rotation block in verify-phase4.sh printed
#    three lines; on 2026-08-25 it printed two, because the create of v1
#    had scrolled past 4000 entries. Nothing was deleted. Every block
#    below names the window it read, in the same shape verify-phase4.sh
#    already uses. Raise it with --lines.
#
# ── WHAT THIS LOG CANNOT TELL YOU ─────────────────────────────────
#
#   CONTENT. Every value is HMAC-SHA256 with a per-cluster salt. The log
#   proves ACCESS: this principal, this path, this instant. It never
#   holds one character of what was read or written.
#
#   WHAT WAS DONE WITH IT. A credential read at 02:14 and used against
#   PostgreSQL at 02:16 leaves one line here and nothing else. Vault
#   sees the fetch; the blast radius is on the other side.
#
#   WHICH LOCAL USER. Every request from WSL2 arrives through the Docker
#   bridge, so .request.remote_address is the bridge gateway for all of
#   them. It cannot separate you from anything else on this machine.
#   `.auth.display_name` and `.auth.accessor` are the real identity
#   fields - which is the reason the operator identity in 4.3 is a NAMED
#   userpass login and not a shared token.
#
#   ANYTHING AT ALL, if the vault-logs named volume is deleted. It is
#   not in the repo, it is not backed up, and anyone in the docker group
#   can remove it. threat-model row 43.
#
# Requires: docker, jq, a running vault container. Vault does NOT need
# to be unsealed and you do NOT need a token: the log is read from the
# filesystem, not through the API.
# ==================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source-path=SCRIPTDIR
# shellcheck source=lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"

LINES=4000
RC=0

hdr()  { printf '\n'; hr; printf '  %s\n' "$*"; hr; }
note() { printf '    %s\n' "$*"; }

usage() {
  cat <<'USAGE'
incident-response.sh - the audit log, asked the questions you ask at 3am.

  reads <vault-path>   who read that secret, and when            (successes only)
  denials              every refused request                     (failures only)
  logins               every AppRole and userpass login          (successes only)
  mints                every SecretID minted, bucketed by minute (successes only)
  policy-writes        every write to an ACL policy              (successes only)
  rotations            every write to a rotated secret           (successes only)
  destroys             every destroyed KV version                (successes only)
  db-creds             every dynamic PostgreSQL credential + lease
  all                  the seven above, in that order

  kv-version-probe     MEASURES whether a ?version=N read is visible in the log
  hash-candidate <v>   HMAC a candidate value the way the log does (needs sudo)

  --lines N            how deep to read the tail (default 4000)

Every count is a LOWER BOUND: the window is a tail, not a history.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --lines) [[ $# -ge 2 ]] || die "--lines needs a number"; LINES="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) break ;;
  esac
done

CMD="${1:-all}"

# ── how many entries did we actually see? ─────────────────────────
# Assign first, validate the VALUE. `wc -l` on an empty stream prints 0
# and exits 0, but the compose exec upstream can fail, and a pipeline's
# exit status under pipefail is not a safe thing to branch on when the
# commands in it use exit codes to mean "found nothing".
SCANNED=""
scan_window() {
  SCANNED="$(audit_tail "$LINES" | wc -l | tr -d ' ')"
  [[ "$SCANNED" =~ ^[0-9]+$ ]] || SCANNED=""
}

window_note() {
  note ""
  if [[ -z "$SCANNED" || "$SCANNED" == "0" ]]; then
    warn "read 0 entries from /vault/logs/audit.log."
    note "Either the vault container is not running, or the audit device is not"
    note "writing. Check:  ./scripts/verify-phase4.sh   and   make logs"
    return
  fi
  note "WINDOW: the last ${SCANNED} audit entries (--lines ${LINES}). Anything older"
  note "has scrolled out of this query and is still in the file. Every count above"
  note "is a LOWER BOUND. Raise it:  $0 --lines $(( LINES * 4 )) ${CMD}"
}

require_log() {
  require_cmd docker jq
  require_docker
  scan_window
}

# ── 1. who read a named secret, and when ──────────────────────────
q_reads() {
  local p="${1:-}"
  [[ -n "$p" ]] || die "usage: $0 reads secret/data/ansible/become"
  hdr "1 - SUCCESSFUL reads of ${p}"
  audit_tail "$LINES" \
    | jq -c --arg p "$p" 'select(.type=="response"
                                 and .request.path==$p
                                 and .request.operation=="read"
                                 and ((.error // "") == ""))
                          | {time,
                             who:      (.auth.display_name // "-"),
                             policies: (.auth.policies // []),
                             accessor: (.auth.accessor // "-"),
                             from:     (.request.remote_address // "-")}' 2>/dev/null \
    | sed 's/^/    /'
  note ""
  note "who = .auth.display_name. approle-terraform / approle-ansible are the"
  note "machine identities; userpass-operator is the human one. A read of this"
  note "path by anything OTHER than the identity that is supposed to consume it"
  note "is the finding - not the count."
  window_note
}

# ── 2. every denial ───────────────────────────────────────────────
q_denials() {
  hdr "2 - DENIALS: every refused request in the window"
  audit_tail "$LINES" \
    | jq -c 'select(.type=="response" and ((.error // "") != ""))
             | {time,
                path:     .request.path,
                op:       .request.operation,
                who:      (.auth.display_name // "-"),
                policies: (.auth.policies // []),
                error}' 2>/dev/null \
    | sed 's/^/    /'
  note ""
  note "This is the ONLY query here that keeps errors. It is the other half of"
  note "every query above and below: those answer what HAPPENED, this answers"
  note "what was ATTEMPTED. Read them as a pair or you will report a refused"
  note "write as a completed rotation - which is exactly what 4.1 shipped."
  note ""
  note "The five deliberate must-fails in this lab appear here on every verify"
  note "run. Expected denials are noise; the finding is a denial from an"
  note "identity that had no reason to be asking. Learn the shape of yours."
  window_note
}

# ── 3. every login ────────────────────────────────────────────────
q_logins() {
  hdr "3 - LOGINS: every successful authentication in the window"
  audit_tail "$LINES" \
    | jq -c 'select(.type=="response"
                    and (.request.path=="auth/approle/login"
                         or (.request.path|test("^auth/userpass/login/")))
                    and ((.error // "") == ""))
             | {time,
                via:      .request.path,
                policies: (.response.auth.policies // []),
                accessor: (.response.auth.accessor // "-"),
                ttl:      (.response.auth.lease_duration // 0),
                from:     (.request.remote_address // "-")}' 2>/dev/null \
    | sed 's/^/    /'
  note ""
  note "ONE login per ansible-playbook run and ONE per terraform WALK, by design"
  note "(secret_id_num_uses=1). Two within a second of each other from a single"
  note "play means a Vault lookup is being re-evaluated - Phase 3 section 5."
  note ""
  note "The accessor is the join key. Take an accessor from here and grep it out"
  note "of the other queries to get everything ONE session did."
  window_note
}

# ── 4. every SecretID mint - a burst is harvesting ────────────────
q_mints() {
  hdr "4 - SECRETID MINTS: a burst is harvesting, not work"
  audit_tail "$LINES" \
    | jq -c 'select(.type=="response"
                    and (.request.path|test("^auth/approle/role/[^/]+/secret-id$"))
                    and ((.error // "") == ""))
             | {time,
                role:     (.request.path | capture("^auth/approle/role/(?<r>[^/]+)/secret-id$").r),
                who:      (.auth.display_name // "-"),
                policies: (.auth.policies // []),
                wrapped:  (.response.wrap_info != null)}' 2>/dev/null \
    | sed 's/^/    /'

  note ""
  note "PER MINUTE - the shape that matters more than the lines:"
  audit_tail "$LINES" \
    | jq -r 'select(.type=="response"
                    and (.request.path|test("^auth/approle/role/[^/]+/secret-id$"))
                    and ((.error // "") == ""))
             | .time[0:16]' 2>/dev/null \
    | sort | uniq -c | sort -rn | head -10 | sed 's/^/    /'
  note ""
  note "Normal here is 1-3 a minute: one per make tf-plan, tf-apply, ansible-run"
  note "or verify script. Ten in a minute with no human running anything is"
  note "HARVESTING - something with the operator's credential stockpiling"
  note "single-use SecretIDs for later. wrapped:false where this repo always"
  note "wraps is the same signal from a different angle."
  note ""
  note "This is the query that watches the escalation operator-policy still has."
  window_note
}

# ── 5. every ACL policy write ─────────────────────────────────────
q_policy_writes() {
  hdr "5 - ACL POLICY WRITES: who changed what a role is allowed to do"
  audit_tail "$LINES" \
    | jq -c 'select(.type=="response"
                    and (.request.path|test("^sys/polic(y|ies/acl)/"))
                    and (.request.operation=="create" or .request.operation=="update"
                         or .request.operation=="delete")
                    and ((.error // "") == ""))
             | {time,
                path:     .request.path,
                op:       .request.operation,
                who:      (.auth.display_name // "-"),
                policies: (.auth.policies // [])}' 2>/dev/null \
    | sed 's/^/    /'
  note ""
  note "Both spellings are matched: modern Vault writes sys/policies/acl/<name>"
  note "and older builds used sys/policy/<name>. Which one your CLI uses is an"
  note "implementation detail; a query that only knew one would miss the event."
  note ""
  note "EXPECTED: three writes per configure run - tf-policy and ansible-policy"
  note "from step_policies, and operator-policy only from configure-operator.sh."
  note "A write to tf-policy that is NOT next to a configure run is the"
  note "escalation in vault/operator-policy.hcl section 7 being used. The next"
  note "thing to look for is a mint (query 4) and then a login (query 3) on the"
  note "role that just got wider, within seconds."
  window_note
}

# ── 6. every rotation ─────────────────────────────────────────────
q_rotations() {
  hdr "6 - ROTATIONS: successful writes to a rotated secret"
  audit_tail "$LINES" \
    | jq -c 'select(.type=="response"
                    and (.request.path=="secret/data/ansible/become"
                         or .request.path=="secret/data/ssh/deploy"
                         or .request.path=="secret/data/ssh/deploy-pub"
                         or .request.path=="secret/data/db/creds"
                         or (.request.path|test("^database/rotate-root/")))
                    and (.request.operation=="create" or .request.operation=="update")
                    and ((.error // "") == ""))
             | {time,
                path:     .request.path,
                op:       .request.operation,
                who:      (.auth.display_name // "-"),
                policies: (.auth.policies // [])}' 2>/dev/null \
    | sed 's/^/    /'
  note ""
  note "The operator writes these paths. ansible-policy and tf-policy hold READ"
  note "and nothing else, so neither should ever appear on a line here - that"
  note "asymmetry is verify-phase4.sh CHECK 3, and this is where you would see"
  note "it break."
  note ""
  note "The AUTHORITY on how many versions exist is KV metadata, not this query:"
  note "    vault kv metadata get secret/ansible/become"
  note "Fewer lines here than versions there means the window is the limit."
  window_note
}

# ── 7. every destroyed KV version ─────────────────────────────────
q_destroys() {
  hdr "7 - DESTROYS: irreversible removals of a KV version"
  audit_tail "$LINES" \
    | jq -c 'select(.type=="response"
                    and (.request.path|test("^secret/(destroy|delete|undelete)/"))
                    and ((.error // "") == ""))
             | {time,
                path:     .request.path,
                versions: (.request.data.versions // "<not in .request.data>"),
                who:      (.auth.display_name // "-"),
                policies: (.auth.policies // [])}' 2>/dev/null \
    | sed 's/^/    /'
  note ""
  note "secret/destroy/ is IRREVERSIBLE - the ciphertext is gone and undelete"
  note "cannot bring it back. secret/delete/ is the soft one and pairs with"
  note "secret/undelete/. Only ONE thing in this repo destroys anything:"
  note "    make close-window-yes   ->   scripts/rotate-and-verify.sh --close-window --yes"
  note "A destroy line with no close-window run behind it is an incident."
  note ""
  note "The versions field is the point of this query and it is ALSO the"
  note "question kv-version-probe exists to answer: if it prints an HMAC or"
  note "'<not in .request.data>', the log cannot tell you WHICH version went."
  window_note
}

# ── 8. every dynamic DB credential, with its lease ────────────────
q_db_creds() {
  hdr "8 - DYNAMIC POSTGRES CREDENTIALS: every mint, with its lease"
  audit_tail "$LINES" \
    | jq -c 'select(.type=="response"
                    and .request.path=="database/creds/terraform"
                    and ((.error // "") == ""))
             | {time,
                who:      (.auth.display_name // "-"),
                policies: (.auth.policies // []),
                lease:    (.response.secret.lease_id // .response.lease_id // "<none in this record>"),
                ttl:      (.response.secret.lease_duration // .response.lease_duration // 0)}' 2>/dev/null \
    | sed 's/^/    /'
  note ""
  note "Each line is a PostgreSQL login that existed for an hour. Two spellings"
  note "of the lease field are tried because where a dynamic secret's lease id"
  note "lands in an audit record depends on the Vault version - if both come"
  note "back '<none in this record>', print one raw entry and look:"
  note "    ./scripts/incident-response.sh --lines $LINES db-creds  # then:"
  note "    make tf-leases"
  note ""
  note "Terraform's ephemeral close does NOT revoke the lease - threat-model"
  note "row 19 - so a line here with no matching revoke is an orphan, not an"
  note "attack. Sweep them:  make tf-clean-leases"
  window_note
}

# ── the Problem F measurement ─────────────────────────────────────
# Phase 4.2's whole close-window argument is "destroy N-1 once every
# consumer is on N". The audit log is the only thing that could answer,
# AFTER THE FACT, whether anybody was still reading N-1. A KV v2 read of
# an old version is
#
#     GET /v1/secret/data/<p>?version=3
#
# and the version is a QUERY PARAMETER, not part of the path - so
# .request.path is identical for every version and the question lives or
# dies on whether .request.data carries it.
#
# This does not reason about that. It produces the read and looks.
q_kv_version_probe() {
  hdr "MEASUREMENT - is a ?version=N read distinguishable in the audit log?"

  require_cmd vault
  if [[ -z "${VAULT_TOKEN:-}" ]]; then
    die "this one needs a token - it makes a real read. source ./scripts/operator-env.sh"
  fi

  local p="secret/ssh/deploy-pub" apipath="secret/data/ssh/deploy-pub" v cur
  cur="$(kv_version "$p")"
  if [[ -z "$cur" ]]; then
    die "cannot read the version of $p"
  fi
  if (( cur < 2 )); then
    die "$p is only at v${cur} - there is no old version to read. Rotate first."
  fi
  v=$(( cur - 1 ))

  note "PATH CHOSEN ON PURPOSE: $p holds a PUBLIC key and nothing else, so"
  note "this measurement never puts a private value on a pipe. Current v${cur};"
  note "reading v${v}."
  note ""
  note "the command that produces the read:"
  note "    vault kv get -version=${v} -field=public_key ${p}"
  vault kv get -version="$v" -field=public_key "$p" >/dev/null 2>&1 \
    || warn "the read failed - v${v} may be destroyed. The log entry is still what matters."
  sleep 1

  note ""
  note "the jq that looks for it, on BOTH record types - a query parameter, if"
  note "it is recorded at all, is recorded on the request:"
  note "    audit_tail 200 | jq -c 'select(.request.path==\"${apipath}\")"
  note "                            | {type, op:.request.operation, data:.request.data}'"
  printf '\n'
  audit_tail 200 \
    | jq -c --arg ap "$apipath" 'select(.request.path==$ap)
             | {type, op: .request.operation, data: .request.data}' 2>/dev/null \
    | tail -n 6 | sed 's/^/    /'
  printf '\n'

  hdr "READ THE .data FIELD ABOVE. There are exactly three answers."
  cat <<'VERDICT'
    (a) data is null, or has no "version" key
        The version is NOT in the log. `.request.path` is identical for a
        read of v1 and a read of v9.

        WHAT THAT COSTS, plainly: "nobody was still reading the retired
        credential" is NOT a claim this lab can make RETROSPECTIVELY. It
        can only be made PROSPECTIVELY, by measuring consumers BEFORE the
        destroy - which is exactly what `make close-window` does and
        exactly why it refuses without --yes. The measurement is the
        control precisely because the log is not one.

    (b) data.version is a long "hmac-sha256:..." string
        It IS recorded, and it is HMAC'd like every other value.

        For a 32-character password that is real protection. For a KV
        VERSION NUMBER it is not: the candidate space is 1..N, about ten
        values, so anything that can compute the HMAC of a candidate can
        recover which version was read by enumeration. The thing that can
        compute it is sys/audit-hash/<device>, and operator-policy
        DENIES that path for this exact reason - see the DELIBERATELY
        ABSENT block in vault/operator-policy.hcl. Low-entropy fields do
        not get confidentiality from a keyed hash; they get it from not
        letting anyone query the oracle.

    (c) data.version is the plain number
        Then the question IS answerable after the fact, on this build:
        filter the reads by .request.data.version and see whether any
        landed on N-1 after the rotation.

    WHAT WOULD ANSWER IT PROPERLY, and whether it is available here:
      - Vault Enterprise can be configured to log request DATA unhashed
        per audit device (hmac_accessor / non-hmac keys). NOT available
        on this build without changing the audit device, which is a
        sudo-protected root action, and unhashing request data trades
        away the property that makes the log safe to keep.
      - The real answer at scale is not the log at all: it is a
        per-consumer version record - each host reporting which version
        it holds - so the question is answered by INVENTORY rather than
        by archaeology. common.sh :: become_consumer_hosts is the
        one-host version of that idea.
VERDICT
  printf '\n'
}

# ── the HMAC oracle ───────────────────────────────────────────────
q_hash_candidate() {
  local val="${1:-}"
  [[ -n "$val" ]] || die "usage: $0 hash-candidate <value>"
  hdr "HMAC a candidate the way the audit device does"

  require_cmd vault
  [[ -n "${VAULT_TOKEN:-}" ]] || die "needs a token. source ./scripts/operator-env.sh"

  note "The ONE thing the audit log can do with a value you already suspect:"
  note "it cannot be reversed, but it CAN be confirmed. sys/audit-hash/<device>"
  note "returns the same HMAC the device would have written, so a candidate can"
  note "be compared against the log."
  note ""
  note "the command:"
  note "    vault write sys/audit-hash/file input=<candidate>"
  note ""
  warn "operator-policy DENIES sys/audit-hash/file. That is deliberate, not an"
  warn "oversight: an oracle that confirms candidates is a confidentiality"
  warn "reduction for every low-entropy field in the log - see kv-version-probe"
  warn "case (b). Running this needs the generate-root ceremony:"
  warn "    ./scripts/configure-operator.sh --recovery"
  note ""

  # Passed on stdin: a candidate value is exactly the sort of thing that
  # must not be in argv (/proc/<pid>/cmdline, mode 0444).
  local out code
  out="$(printf '%s' "$val" | vault write "sys/audit-hash/${AUDIT_DEVICE}" input=- 2>&1)"; code=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  printf '\n'
  if (( code != 0 )); then
    note "exit code: $code  - expected, as the operator."
  fi
  note "CONFIRM THE EXACT FORM ON THIS BUILD before relying on it. The device"
  note "path is the mount name without the trailing slash, so 'file/' -> 'file':"
  note "    vault audit list                # names the device   (needs sudo)"
  note "    vault path-help sys/audit-hash/file"
  printf '\n'
}

q_all() {
  q_reads       "$VAULT_BECOME_DATA_PATH"
  q_denials
  q_logins
  q_mints
  q_policy_writes
  q_rotations
  q_destroys
  q_db_creds
  printf '\n'
  hr
  printf '  Eight queries, one window of %s entries.\n' "${SCANNED:-?}"
  hr
  note "Correlate by .auth.accessor, not by time: two things can happen in the"
  note "same second and one accessor is one session."
  note ""
  note "None of this tells you what was DONE with anything, and none of it"
  note "survives 'docker volume rm vault-logs'. Read the header of this file."
  printf '\n'
}

case "$CMD" in
  reads)             require_log; q_reads "${2:-}" ;;
  denials)           require_log; q_denials ;;
  logins)            require_log; q_logins ;;
  mints)             require_log; q_mints ;;
  policy-writes)     require_log; q_policy_writes ;;
  rotations)         require_log; q_rotations ;;
  destroys)          require_log; q_destroys ;;
  db-creds)          require_log; q_db_creds ;;
  all)               require_log; q_all ;;
  kv-version-probe)  require_log; q_kv_version_probe ;;
  hash-candidate)    require_log; q_hash_candidate "${2:-}" ;;
  -h|--help)         usage ;;
  *)                 usage; die "unknown query: $CMD" ;;
esac

exit $RC
