-- ══════════════════════════════════════════════════════════════════
-- vault/postgres-init.sql — cluster bootstrap for the Phase 2 database.
--
-- Applied by scripts/configure-phase2.sh over the container's LOCAL
-- socket, where the official image's pg_hba trusts connections:
--
--   docker compose exec -T postgres psql -U postgres -f - < this file
--
-- It is NOT mounted into /docker-entrypoint-initdb.d, because that only
-- runs against an empty data volume. Everything below is idempotent, so
-- it also fixes a half-configured cluster.
--
-- Contains no passwords. vault_root is created WITHOUT one and therefore
-- cannot authenticate over TCP until configure-phase2.sh sets a throwaway
-- password on stdin — which Vault then replaces via database/rotate-root.
-- ══════════════════════════════════════════════════════════════════
\set ON_ERROR_STOP on

-- ── Roles ─────────────────────────────────────────────────────────

-- app_owner owns everything durable and can never log in. Objects created
-- by a 1-hour dynamic role are handed to app_owner, so the schema outlives
-- the credential that created it.
SELECT 'CREATE ROLE app_owner NOLOGIN'
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_owner')\gexec

-- vault_root is the only account Vault itself uses. CREATEROLE, not
-- SUPERUSER: it can mint and drop the dynamic roles and nothing else.
SELECT 'CREATE ROLE vault_root WITH LOGIN CREATEROLE'
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'vault_root')\gexec

-- PostgreSQL 16 tightened CREATEROLE: a CREATEROLE role may only GRANT
-- roles it holds ADMIN OPTION on. Without this, the creation statement
-- `CREATE ROLE "{{name}}" ... IN ROLE app_owner` fails with
-- "must have admin option on role \"app_owner\"".
GRANT app_owner TO vault_root WITH ADMIN OPTION;

-- ── Database ──────────────────────────────────────────────────────

SELECT 'CREATE DATABASE appdb OWNER app_owner'
 WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'appdb')\gexec

\connect appdb

-- Deny-by-default, the same posture as the Vault policies. A dynamic role
-- reaches appdb only by inheriting app_owner, never on its own account.
REVOKE ALL ON DATABASE appdb FROM PUBLIC;
GRANT ALL PRIVILEGES ON DATABASE appdb TO app_owner;

-- vault_root needs its own CONNECT: the creation and revocation statements
-- run inside appdb, and membership of app_owner alone would give it more
-- than it needs on the objects there.
GRANT CONNECT ON DATABASE appdb TO vault_root;

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT ALL ON SCHEMA public TO app_owner;

-- ── Report ────────────────────────────────────────────────────────
SELECT rolname, rolcanlogin, rolcreaterole
  FROM pg_roles
 WHERE rolname IN ('app_owner', 'vault_root')
 ORDER BY rolname;
