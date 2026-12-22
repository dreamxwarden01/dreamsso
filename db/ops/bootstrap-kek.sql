-- Explicit DBA step for an attended, quiesced enrollment on a split database.
-- Never invoke from the automatic migration job. An empty ledger blocks startup.
-- psql -X -v ON_ERROR_STOP=1 -v target_database=NAME -d NAME -f db/ops/bootstrap-kek.sql
-- Provision credentials separately. Repeating this transaction preserves every
-- application row, generation, release decision and existing login credential.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
SET LOCAL dreamsso.target_database = :'target_database';

DO $provision$
DECLARE
  target constant text := current_setting('dreamsso.target_database');
  operators constant text[] := ARRAY['dreamsso_kek_reader', 'dreamsso_kek_maintainer'];
  sources constant text[] := ARRAY[
    'signing_keys', 'totp_credentials', 'email_otps', 'email_change_operations',
    'invitation_mail_jobs', 'settings', 'registration_completions'
  ];
  relation text;
  principal name;
  ledger oid;
BEGIN
  IF current_setting('server_version_num')::int < 170000 OR pg_is_in_recovery()
     OR session_user <> current_user OR NOT (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)
     OR current_database() <> target OR target IN ('postgres','template0','template1')
     OR (SELECT datistemplate FROM pg_database WHERE datname=current_database()) THEN
    RAISE EXCEPTION 'Direct DBA login to the specified dedicated DreamSSO primary required';
  END IF;
  IF NOT pg_try_advisory_xact_lock(491702326::bigint)
     OR NOT pg_try_advisory_xact_lock(8246113::bigint)
     OR EXISTS (SELECT FROM pg_stat_activity WHERE datname=target
                AND backend_type='client backend' AND pid<>pg_backend_pid())
     OR EXISTS (SELECT FROM pg_prepared_xacts WHERE database=target) THEN
    RAISE EXCEPTION 'Quiesce application, migration and maintenance sessions before provisioning';
  END IF;
  IF NOT EXISTS (
    SELECT FROM pg_class c JOIN pg_roles r ON r.oid=c.relowner
    WHERE c.oid='public.dreamsso_role_profile'::regclass AND c.relkind='r' AND r.rolsuper
      AND NOT c.relrowsecurity AND NOT c.relhassubclass
  ) OR (SELECT count(*)<>1 OR NOT bool_and(profile='split-v1') FROM public.dreamsso_role_profile)
    OR (SELECT count(*)=0 OR count(script_sha256)<>count(*) FROM public.schema_migrations)
    OR (SELECT count(*) FROM pg_roles WHERE rolname IN ('dreamsso_runtime','dreamsso_migrator','dreamsso_owner')
        AND NOT (rolsuper OR rolinherit OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
        AND rolcanlogin=(rolname<>'dreamsso_owner'))<>3 THEN
    RAISE EXCEPTION 'Complete the split-v1 database migration first';
  END IF;

  IF to_regclass('public.sso_kek_epochs') IS NULL THEN
    IF EXISTS (SELECT FROM pg_roles WHERE rolname=ANY(operators)) THEN
      RAISE EXCEPTION 'Refusing to adopt unbound cluster roles or recreate a missing ledger';
    END IF;
    CREATE ROLE dreamsso_kek_reader LOGIN NOINHERIT;
    CREATE ROLE dreamsso_kek_maintainer LOGIN NOINHERIT;
    CREATE TABLE public.sso_kek_epochs (
      epoch bigint PRIMARY KEY CHECK (epoch > 0),
      operation uuid NOT NULL UNIQUE,
      ticket jsonb NOT NULL,
      released boolean NOT NULL DEFAULT false,
      release_tag text,
      CONSTRAINT release_consistent CHECK (released = (release_tag IS NOT NULL)),
      CONSTRAINT release_format CHECK (release_tag COLLATE "C" ~ '^[0-9a-f]{64}$')
    );
  END IF;
  IF (SELECT count(*) FROM pg_roles WHERE rolname=ANY(operators)
      AND rolcanlogin AND NOT (rolsuper OR rolinherit OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))<>2
     OR EXISTS (SELECT FROM pg_auth_members m JOIN pg_roles r ON r.oid IN (m.member,m.roleid)
                WHERE r.rolname=ANY(operators)) THEN
    RAISE EXCEPTION 'Unexpected KEK operator role attributes or membership';
  END IF;
  ledger := 'public.sso_kek_epochs'::regclass;
  IF NOT EXISTS (
    SELECT FROM pg_class c JOIN pg_roles r ON r.oid=c.relowner
    WHERE c.oid=ledger AND r.rolsuper AND c.relkind='r' AND c.relpersistence='p'
      AND NOT (c.relispartition OR c.relrowsecurity OR c.relhassubclass OR c.relhasrules)
  ) OR EXISTS (SELECT FROM pg_trigger WHERE tgrelid=ledger AND NOT tgisinternal)
    OR (SELECT count(*) FROM pg_attribute WHERE attrelid=ledger AND attnum>0 AND NOT attisdropped)<>5
    OR (SELECT count(*)<>1 OR NOT bool_and(adnum=4 AND pg_get_expr(adbin,adrelid)='false')
        FROM pg_attrdef WHERE adrelid=ledger)
    OR (SELECT array_agg(a.attname::text||':'||t.typname::text||CASE WHEN a.attnotnull THEN '' ELSE '?' END ORDER BY a.attnum)
        FROM pg_attribute a JOIN pg_type t ON a.atttypid=t.oid WHERE a.attrelid=ledger
        AND a.attnum>0 AND NOT a.attisdropped AND a.attidentity='' AND a.attgenerated=''
        AND t.typnamespace='pg_catalog'::regnamespace)
      IS DISTINCT FROM ARRAY['epoch:int8','operation:uuid','ticket:jsonb','released:bool','release_tag:text?']
    OR (SELECT count(*) FROM pg_constraint k JOIN pg_index i ON i.indexrelid=k.conindid
        WHERE k.conrelid=ledger AND k.convalidated AND NOT k.condeferrable
        AND i.indisvalid AND i.indisready AND i.indisunique
        AND ((k.contype='p' AND k.conkey=ARRAY[1]::smallint[])
          OR (k.contype='u' AND k.conkey=ARRAY[2]::smallint[])))<>2
    OR (SELECT count(*) FROM pg_constraint WHERE conrelid=ledger AND contype='c' AND convalidated
        AND conname IN ('sso_kek_epochs_epoch_check','release_consistent','release_format'))<>3 THEN
    RAISE EXCEPTION 'Unexpected KEK ledger owner, columns or constraints';
  END IF;

  EXECUTE format('REVOKE CREATE, TEMPORARY ON DATABASE %I FROM dreamsso_kek_reader, dreamsso_kek_maintainer', target);
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO dreamsso_kek_reader, dreamsso_kek_maintainer', target);
  REVOKE CREATE ON SCHEMA public FROM dreamsso_kek_reader, dreamsso_kek_maintainer;
  GRANT USAGE ON SCHEMA public TO dreamsso_kek_reader, dreamsso_kek_maintainer;
  REVOKE ALL ON public.dreamsso_role_profile FROM dreamsso_kek_reader, dreamsso_kek_maintainer;
  GRANT SELECT ON public.dreamsso_role_profile TO dreamsso_kek_reader, dreamsso_kek_maintainer;
  REVOKE ALL ON public.sso_kek_epochs FROM PUBLIC, dreamsso_owner, dreamsso_runtime, dreamsso_migrator,
    dreamsso_kek_reader, dreamsso_kek_maintainer;
  GRANT SELECT ON public.sso_kek_epochs TO dreamsso_runtime, dreamsso_migrator, dreamsso_kek_reader, dreamsso_kek_maintainer;
  GRANT INSERT (epoch,operation,ticket), UPDATE (released,release_tag)
    ON public.sso_kek_epochs TO dreamsso_kek_maintainer;
  IF EXISTS (
    SELECT FROM (
      SELECT relacl AS acl FROM pg_class WHERE oid=ledger
      UNION ALL
      SELECT attacl FROM pg_attribute WHERE attrelid=ledger AND attnum>0
    ) rights CROSS JOIN LATERAL aclexplode(rights.acl) entry
    WHERE entry.grantee<>(SELECT relowner FROM pg_class WHERE oid=ledger)
      AND (entry.is_grantable OR entry.grantee NOT IN ('dreamsso_runtime'::regrole,
        'dreamsso_migrator'::regrole,'dreamsso_kek_reader'::regrole,'dreamsso_kek_maintainer'::regrole))
  ) THEN
    RAISE EXCEPTION 'Unexpected KEK ledger grantee or grant option';
  END IF;

  FOREACH relation IN ARRAY sources LOOP
    IF NOT EXISTS (SELECT FROM pg_class c WHERE c.relnamespace='public'::regnamespace
       AND c.relname=relation AND c.relkind='r' AND c.relowner='dreamsso_owner'::regrole
       AND NOT (c.relrowsecurity OR c.relispartition OR c.relhassubclass)) THEN
      RAISE EXCEPTION 'Invalid KEK source table or owner';
    END IF;
    EXECUTE format('REVOKE ALL ON public.%I FROM dreamsso_kek_reader, dreamsso_kek_maintainer',relation);
    EXECUTE format('GRANT SELECT ON public.%I TO dreamsso_kek_reader, dreamsso_kek_maintainer',relation);
    -- PostgreSQL 17 allows EXCLUSIVE table locks with MAINTAIN. Avoid
    -- granting table-wide UPDATE merely to acquire a maintenance lock.
    EXECUTE format('GRANT MAINTAIN ON public.%I TO dreamsso_kek_maintainer',relation);
  END LOOP;
  GRANT UPDATE (private_key_enc) ON public.signing_keys TO dreamsso_kek_maintainer;
  GRANT UPDATE (secret_enc) ON public.totp_credentials TO dreamsso_kek_maintainer;
  GRANT UPDATE (code_enc) ON public.email_otps TO dreamsso_kek_maintainer;
  GRANT UPDATE (token_enc) ON public.email_change_operations TO dreamsso_kek_maintainer;
  GRANT UPDATE (payload_enc) ON public.invitation_mail_jobs TO dreamsso_kek_maintainer;
  GRANT UPDATE (value) ON public.settings TO dreamsso_kek_maintainer;

  FOREACH principal IN ARRAY operators LOOP
    IF has_database_privilege(principal,target,'CREATE,TEMP')
       OR has_schema_privilege(principal,'public','CREATE')
       OR EXISTS (SELECT FROM pg_class c WHERE c.relnamespace='public'::regnamespace
          AND c.relkind IN ('r','p','f','m','v') AND (
            has_table_privilege(principal,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES')
            OR (has_table_privilege(principal,c.oid,'MAINTAIN')
              AND (principal='dreamsso_kek_reader' OR c.relname<>ALL(sources)))
            OR (has_any_column_privilege(principal,c.oid,'SELECT')
              AND c.relname<>ALL(sources) AND c.relname NOT IN ('sso_kek_epochs','dreamsso_role_profile'))
            OR (has_any_column_privilege(principal,c.oid,'INSERT,UPDATE,REFERENCES')
              AND (principal='dreamsso_kek_reader' OR (c.relname<>ALL(sources) AND c.oid<>ledger))))) THEN
      RAISE EXCEPTION 'Unexpected KEK operator grants';
    END IF;
  END LOOP;
END
$provision$;

COMMIT;
