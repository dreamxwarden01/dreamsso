-- Run once per dedicated PG 17+ cluster, or repeat against the marked database.
-- Connect directly as the existing DBA with all application writers stopped.
-- psql -X -v ON_ERROR_STOP=1 -v target_database=NAME -d NAME -f db/ops/bootstrap-roles.sql
-- Provision login credentials separately. This script neither changes existing
-- credentials nor transfers database, schema, extension or KEK ownership.
-- Run the candidate's migration job before allowing the new runtime to start.
-- KEK roles and their ledger require a separate, attended bootstrap-kek.sql.

\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
SET LOCAL dreamsso.target_database = :'target_database';

DO $bootstrap$
DECLARE
  target text := current_setting('dreamsso.target_database');
  marked boolean := to_regclass('public.dreamsso_role_profile') IS NOT NULL;
  role_names constant text[] := ARRAY['dreamsso_owner','dreamsso_migrator','dreamsso_runtime'];
  application_tables constant text[] := ARRAY[
    'identities','webauthn_credentials','totp_credentials','app_icon_assets','oauth_clients',
    'signing_keys','devices','sessions','rp_retired_sessions','rp_login_history','refresh_tokens','org_roles',
    'app_role_catalog','org_role_app_defaults','user_org_roles','user_app_role_overrides',
    'org_audit_log','role_permissions','user_permission_overrides','user_app_roles','user_app_denials',
    'email_otps','email_otp_limits','settings','event_outbox','event_destinations','event_recoveries',
    'app_roles','app_role_catalogs','processed_events','app_role_sync_state','app_role_effective',
    'password_reset_tokens','email_verification_tokens','email_change_operations','audit_log',
    'invitation_codes','invitation_requests','invitation_mail_jobs','registration_completions',
    'invitation_mail_requests','app_icon_operations','app_icon_jobs','processed_events_v2_wire',
    'schema_migrations'
  ];
  obj record;
  name_in_scope text;
BEGIN
  IF current_setting('server_version_num')::int < 170000 OR pg_is_in_recovery()
     OR session_user <> current_user OR NOT (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)
     OR current_database() <> target OR target IN ('postgres','template0','template1')
     OR (SELECT datistemplate FROM pg_database WHERE datname = current_database()) THEN
    RAISE EXCEPTION 'Direct DBA login to the specified dedicated DreamSSO primary required';
  END IF;
  IF NOT pg_try_advisory_xact_lock(491702326::bigint) OR NOT pg_try_advisory_xact_lock(8246113::bigint)
     OR EXISTS (SELECT FROM pg_stat_activity WHERE datname = target
                AND backend_type = 'client backend' AND pid <> pg_backend_pid())
     OR EXISTS (SELECT FROM pg_prepared_xacts WHERE database = target) THEN
    RAISE EXCEPTION 'Quiesce application, migration and maintenance sessions before provisioning';
  END IF;
  IF (SELECT count(*) FROM pg_extension WHERE extname IN ('citext','pgcrypto')
      AND extnamespace = 'public'::regnamespace) <> 2 THEN
    RAISE EXCEPTION 'Install citext and pgcrypto in public as the DBA first';
  END IF;

  IF NOT marked THEN
    IF to_regclass('public.sso_kek_epochs') IS NOT NULL THEN
      RAISE EXCEPTION 'Refusing to adopt an unbound KEK ledger';
    END IF;
    IF EXISTS (SELECT FROM pg_roles WHERE rolname = ANY(role_names)) THEN
      RAISE EXCEPTION 'Unmarked database cannot adopt existing cluster roles';
    END IF;
    -- Accept a clean database or an installed SSO with its migration history.
    IF to_regclass('public.identities') IS NULL THEN
      IF EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace
                 AND relkind IN ('r','p','f','v','m','S')) THEN
        RAISE EXCEPTION 'Expected an empty database for initial provisioning';
      END IF;
    ELSIF to_regclass('public.schema_migrations') IS NULL
       OR to_regclass('public.oauth_clients') IS NULL
       OR to_regclass('public.signing_keys') IS NULL
       OR to_regclass('public.settings') IS NULL THEN
      RAISE EXCEPTION 'Existing database lacks the installed DreamSSO schema or migration history';
    END IF;

    CREATE ROLE dreamsso_owner NOLOGIN NOINHERIT;
    CREATE ROLE dreamsso_migrator LOGIN NOINHERIT;
    CREATE ROLE dreamsso_runtime LOGIN NOINHERIT;
    GRANT dreamsso_owner TO dreamsso_migrator WITH INHERIT FALSE, SET TRUE;
    CREATE TABLE public.dreamsso_role_profile (
      profile text PRIMARY KEY CHECK (profile = 'split-v1')
    );
    INSERT INTO public.dreamsso_role_profile(profile) VALUES ('split-v1');
  END IF;
  IF NOT EXISTS (
    SELECT FROM pg_class c JOIN pg_roles r ON r.oid=c.relowner
    WHERE c.oid='public.dreamsso_role_profile'::regclass AND r.rolsuper
      AND c.relkind='r' AND NOT c.relrowsecurity AND NOT c.relhassubclass
  ) OR (SELECT count(*) FROM public.dreamsso_role_profile) <> 1
    OR NOT EXISTS (SELECT FROM public.dreamsso_role_profile WHERE profile='split-v1') THEN
    RAISE EXCEPTION 'Invalid role profile or owner';
  END IF;

  -- Refuse a changed role graph. In particular a login cannot inherit the
  -- migration owner, grant it onward or join a pre-defined cluster role.
  IF (SELECT count(*) FROM pg_roles r WHERE r.rolname = ANY(role_names)
      AND NOT (rolsuper OR rolinherit OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
      AND rolcanlogin = (rolname <> 'dreamsso_owner')) <> 3
    OR (SELECT count(*) FROM pg_auth_members m
        WHERE m.roleid='dreamsso_owner'::regrole AND m.member='dreamsso_migrator'::regrole
          AND m.set_option AND NOT (m.admin_option OR m.inherit_option)) <> 1
    OR EXISTS (
      SELECT FROM pg_auth_members m JOIN pg_roles a ON a.oid=m.roleid JOIN pg_roles b ON b.oid=m.member
      WHERE (a.rolname=ANY(role_names) OR b.rolname=ANY(role_names))
        AND NOT (a.rolname='dreamsso_owner' AND b.rolname='dreamsso_migrator'
                 AND m.set_option AND NOT (m.admin_option OR m.inherit_option))
    ) THEN
    RAISE EXCEPTION 'Unexpected DreamSSO role attributes or membership';
  END IF;
  EXECUTE format('REVOKE CREATE, TEMPORARY ON DATABASE %I FROM PUBLIC, dreamsso_owner, dreamsso_migrator, dreamsso_runtime', target);
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO dreamsso_migrator, dreamsso_runtime', target);
  REVOKE CREATE ON SCHEMA public FROM PUBLIC, dreamsso_migrator, dreamsso_runtime;
  GRANT USAGE ON SCHEMA public TO dreamsso_owner, dreamsso_migrator, dreamsso_runtime;
  GRANT CREATE ON SCHEMA public TO dreamsso_owner;
  ALTER DEFAULT PRIVILEGES FOR ROLE dreamsso_owner REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

  REVOKE ALL ON public.dreamsso_role_profile FROM PUBLIC, dreamsso_owner, dreamsso_migrator, dreamsso_runtime;
  GRANT SELECT ON public.dreamsso_role_profile TO dreamsso_owner, dreamsso_migrator, dreamsso_runtime;
  IF to_regclass('public.sso_kek_epochs') IS NOT NULL THEN
    IF NOT EXISTS (
      SELECT FROM pg_class c JOIN pg_roles r ON r.oid=c.relowner
      WHERE c.oid='public.sso_kek_epochs'::regclass AND c.relkind='r' AND r.rolsuper
        AND NOT (c.relrowsecurity OR c.relhassubclass OR c.relispartition)
    ) OR to_regrole('dreamsso_kek_reader') IS NULL OR to_regrole('dreamsso_kek_maintainer') IS NULL THEN
      RAISE EXCEPTION 'Expected a DBA-owned KEK ledger with separate operator roles';
    END IF;
    -- Preserve the existing, direct reader/maintainer grants. Application DDL
    -- runs under dreamsso_owner and does not need to inspect the ledger.
    REVOKE ALL ON public.sso_kek_epochs FROM PUBLIC, dreamsso_owner, dreamsso_migrator, dreamsso_runtime;
    GRANT SELECT ON public.sso_kek_epochs TO dreamsso_runtime, dreamsso_migrator;
  END IF;

  -- Scope every ownership change by schema, name and kind. ALTER TABLE
  -- transfers the underlying indexes and linked identity sequences with it.
  FOR obj IN
    SELECT c.oid, c.relname, c.relkind, c.relowner, c.relispartition, c.relrowsecurity, c.relhassubclass
    FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace
      AND (c.relname = ANY(application_tables) OR c.relname='sso_login_flow_seq')
  LOOP
    IF obj.relkind <> (CASE WHEN obj.relname='sso_login_flow_seq' THEN 'S' ELSE 'r' END)::"char"
       OR obj.relispartition OR obj.relrowsecurity OR obj.relhassubclass
       OR EXISTS (SELECT FROM pg_depend WHERE classid='pg_class'::regclass
                  AND objid=obj.oid AND deptype='e') THEN
      RAISE EXCEPTION 'Unexpected relation in the DreamSSO ownership list';
    END IF;
    IF obj.relowner <> 'dreamsso_owner'::regrole THEN
      IF marked THEN RAISE EXCEPTION 'Unexpected application owner after enrollment'; END IF;
      EXECUTE format('ALTER %s public.%I OWNER TO dreamsso_owner',
        CASE WHEN obj.relkind='S' THEN 'SEQUENCE' ELSE 'TABLE' END, obj.relname);
    END IF;
  END LOOP;
  FOREACH name_in_scope IN ARRAY ARRAY['set_updated_at','invalidate_login_flows','invalidate_email_change_operation','prevent_username_removal','advance_profile_revision']
  LOOP
    SELECT p.oid, p.proowner, p.prorettype, p.prosecdef, p.prokind INTO obj
      FROM pg_proc p WHERE p.oid=to_regprocedure(format('public.%I()',name_in_scope));
    IF NOT FOUND THEN CONTINUE; END IF;
    IF obj.prokind <> 'f' OR obj.prorettype <> 'trigger'::regtype OR obj.prosecdef
       OR EXISTS (SELECT FROM pg_depend WHERE classid='pg_proc'::regclass
                  AND objid=obj.oid AND deptype='e') THEN
      RAISE EXCEPTION 'Unexpected function in the DreamSSO ownership list';
    END IF;
    IF obj.proowner <> 'dreamsso_owner'::regrole THEN
      IF marked THEN RAISE EXCEPTION 'Unexpected trigger owner after enrollment'; END IF;
      EXECUTE format('ALTER FUNCTION public.%I() OWNER TO dreamsso_owner', name_in_scope);
    END IF;
  END LOOP;
END
$bootstrap$;

COMMIT;
