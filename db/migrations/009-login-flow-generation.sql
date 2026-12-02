SET LOCAL lock_timeout='5s';

-- CACHE 1 preserves allocation order across connections. Markers may have gaps
-- after rollbacks; their order, never contiguity or wall-clock time, is relevant.
CREATE SEQUENCE IF NOT EXISTS sso_login_flow_seq AS bigint
  INCREMENT BY 1 MINVALUE 1 START WITH 1 CACHE 1 NO CYCLE;
ALTER TABLE identities ADD COLUMN IF NOT EXISTS login_generation bigint NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS login_flow_generation bigint;
ALTER TABLE email_otps ADD COLUMN IF NOT EXISTS login_generation bigint NOT NULL DEFAULT 0;
DO $login_generation_constraint$
BEGIN
  IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='identities'::regclass AND conname='identities_login_generation_check') THEN
    ALTER TABLE identities ADD CONSTRAINT identities_login_generation_check CHECK(login_generation>=0);
  END IF;
  IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='sessions'::regclass AND conname='sessions_login_flow_generation_check') THEN
    ALTER TABLE sessions ADD CONSTRAINT sessions_login_flow_generation_check CHECK(login_flow_generation>0);
  END IF;
  IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='email_otps'::regclass AND conname='email_otps_login_generation_check') THEN
    ALTER TABLE email_otps ADD CONSTRAINT email_otps_login_generation_check CHECK(login_generation>=0);
  END IF;
END $login_generation_constraint$;

-- Cover every status writer, including a later restore. Existing active
-- sessions remain untouched by migration; normal suspension revokes them and
-- retains its RP logout intents in the existing transaction.
CREATE OR REPLACE FUNCTION invalidate_login_flows() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.login_generation IS DISTINCT FROM OLD.login_generation THEN
    RAISE EXCEPTION 'login_generation_is_managed' USING ERRCODE='23514';
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status OR NEW.deleted_at IS DISTINCT FROM OLD.deleted_at THEN
    NEW.login_generation := nextval('sso_login_flow_seq');
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS trg_identity_login_generation ON identities;
CREATE TRIGGER trg_identity_login_generation BEFORE UPDATE ON identities
  FOR EACH ROW EXECUTE FUNCTION invalidate_login_flows();
