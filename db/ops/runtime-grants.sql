-- Apply in the migration transaction after SET LOCAL ROLE dreamsso_owner.
-- New objects start private. Add a deliberate grant here in the release
-- that introduces each business table. No wildcard schema grants.
DO $grant_runtime$
DECLARE
  rw_tables constant text[] := ARRAY[
    'webauthn_credentials','totp_credentials','oauth_clients','sessions','org_roles',
    'org_role_app_defaults','user_app_role_overrides','user_permission_overrides',
    'email_otps','settings','event_outbox','app_roles','processed_events','email_change_operations'
  ];
  upserts constant text[] := ARRAY[
    'identities','rp_login_history','signing_keys','user_org_roles','role_permissions','email_otp_limits',
    'event_destinations','app_role_catalogs','app_role_sync_state','app_role_effective',
    'invitation_codes','invitation_mail_jobs','app_icon_operations','app_icon_jobs'
  ];
  inserts constant text[] := ARRAY[
    'app_icon_assets','rp_retired_sessions','invitation_mail_requests',
    'invitation_requests','processed_events_v2_wire','org_audit_log'
  ];
  expiring constant text[] := ARRAY['event_recoveries','registration_completions'];
  retained constant text[] := ARRAY[
    'devices','app_role_catalog','user_app_roles','user_app_denials',
    'password_reset_tokens','email_verification_tokens','audit_log'
  ];
  relation text;
  rights text;
  sequence_oid regclass;
  metadata text;
BEGIN
  IF current_user <> 'dreamsso_owner' OR session_user <> 'dreamsso_migrator'
     OR (SELECT count(*) FROM public.dreamsso_role_profile WHERE profile='split-v1') <> 1 THEN
    RAISE EXCEPTION 'Expected the provisioned DreamSSO migrator and owner';
  END IF;

  FOREACH relation IN ARRAY rw_tables || upserts || inserts || expiring || retained ||
                           ARRAY['refresh_tokens','schema_migrations']
  LOOP
    IF NOT EXISTS (
      SELECT FROM pg_catalog.pg_class c WHERE c.relnamespace='public'::regnamespace
        AND c.relname=relation AND c.relkind='r' AND c.relowner=current_user::regrole
        AND NOT c.relispartition AND NOT c.relrowsecurity AND NOT c.relhassubclass
    ) THEN RAISE EXCEPTION 'Unexpected DreamSSO table or owner: %', relation; END IF;
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC, dreamsso_runtime, dreamsso_migrator', relation);
    rights := CASE
      WHEN relation=ANY(rw_tables) THEN 'SELECT, INSERT, UPDATE, DELETE'
      WHEN relation=ANY(upserts) THEN 'SELECT, INSERT, UPDATE'
      WHEN relation=ANY(inserts) THEN 'SELECT, INSERT'
      WHEN relation=ANY(expiring) THEN 'SELECT, INSERT, DELETE'
      WHEN relation='schema_migrations' THEN 'SELECT'
    END;
    IF rights IS NOT NULL THEN
      EXECUTE format('GRANT %s ON TABLE public.%I TO dreamsso_runtime', rights, relation);
    END IF;
  END LOOP;

  GRANT SELECT (client_id, revoked_at), UPDATE (revoked_at) ON public.refresh_tokens TO dreamsso_runtime;
  GRANT UPDATE (cleared_at, cleared_by) ON public.org_audit_log TO dreamsso_runtime;
  -- PostgreSQL requires UPDATE on at least one column for SELECT FOR UPDATE.
  GRANT UPDATE (created_at) ON public.invitation_requests TO dreamsso_runtime;
  GRANT UPDATE (accepted_at) ON public.processed_events_v2_wire TO dreamsso_runtime;

  REVOKE ALL ON SEQUENCE public.sso_login_flow_seq FROM PUBLIC, dreamsso_runtime, dreamsso_migrator;
  GRANT USAGE ON SEQUENCE public.sso_login_flow_seq TO dreamsso_runtime;
  -- Identity sequences follow the table owner. Never grant setval.
  FOREACH sequence_oid IN ARRAY ARRAY[
    pg_catalog.pg_get_serial_sequence('public.event_outbox','sequence')::regclass,
    pg_catalog.pg_get_serial_sequence('public.audit_log','id')::regclass
  ] LOOP
    IF sequence_oid IS NULL THEN RAISE EXCEPTION 'Missing identity sequence'; END IF;
    EXECUTE format('REVOKE ALL ON SEQUENCE %s FROM PUBLIC, dreamsso_runtime, dreamsso_migrator', sequence_oid);
  END LOOP;
  REVOKE ALL ON FUNCTION public.set_updated_at(), public.invalidate_login_flows(),
    public.invalidate_email_change_operation(), public.prevent_username_removal(),
    public.advance_profile_revision() FROM PUBLIC, dreamsso_runtime, dreamsso_migrator;
  GRANT EXECUTE ON FUNCTION public.set_updated_at(), public.invalidate_login_flows(),
    public.invalidate_email_change_operation(), public.prevent_username_removal(),
    public.advance_profile_revision() TO dreamsso_runtime;

  FOREACH metadata IN ARRAY ARRAY['public.schema_migrations','public.dreamsso_role_profile','public.sso_kek_epochs']
  LOOP
    IF to_regclass(metadata) IS NULL AND metadata='public.sso_kek_epochs' THEN CONTINUE; END IF;
    IF NOT has_table_privilege('dreamsso_runtime',metadata,'SELECT')
       OR has_table_privilege('dreamsso_runtime',metadata,'INSERT, UPDATE, DELETE, TRUNCATE, TRIGGER, REFERENCES, MAINTAIN')
       OR has_any_column_privilege('dreamsso_runtime',metadata,'INSERT, UPDATE, REFERENCES') THEN
      RAISE EXCEPTION 'DreamSSO runtime metadata must be read-only';
    END IF;
  END LOOP;

  -- The ledger belongs to the DBA. Validate the effective grants after
  -- SET LOCAL ROLE without granting the DDL owner access to any tickets.
  IF to_regclass('public.sso_kek_epochs') IS NOT NULL THEN
    IF NOT EXISTS (SELECT FROM pg_class c JOIN pg_roles r ON c.relowner=r.oid
                   WHERE c.oid='public.sso_kek_epochs'::regclass AND r.rolsuper AND c.relkind='r')
       OR NOT has_table_privilege(session_user, 'public.sso_kek_epochs','SELECT')
       OR has_table_privilege(session_user, 'public.sso_kek_epochs','INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
       OR has_any_column_privilege(session_user, 'public.sso_kek_epochs','INSERT,UPDATE,REFERENCES')
       OR has_table_privilege(current_user, 'public.sso_kek_epochs','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER,REFERENCES,MAINTAIN')
       OR has_any_column_privilege(current_user, 'public.sso_kek_epochs','SELECT,INSERT,UPDATE,REFERENCES') THEN
      RAISE EXCEPTION 'Unexpected KEK ledger ownership or migration grants';
    END IF;
  END IF;
END
$grant_runtime$;
