-- Maintenance migration. Upgrade profile consumers before creating unlabelled accounts.
SET LOCAL lock_timeout='5s';

ALTER TABLE identities ALTER COLUMN username DROP NOT NULL;

-- A blank name is never a login alias. Accounts without a name must retain
-- an email address. The live citext uniqueness index already permits many NULLs.
DO $login_identifier$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid='identities'::regclass
                    AND conname='identities_login_identifier') THEN
    ALTER TABLE identities ADD CONSTRAINT identities_login_identifier
      CHECK (COALESCE(username::text, email::text, '') ~ '[^[:space:]]');
  END IF;
END
$login_identifier$;

-- Clearing a name would reset first-assignment eligibility. A rename (and
-- soft deletion via deleted_at) keeps that eligibility consumed.
CREATE OR REPLACE FUNCTION prevent_username_removal() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.username IS NOT NULL AND NEW.username IS NULL THEN
    RAISE EXCEPTION 'username_removal_forbidden' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER trg_identity_username BEFORE UPDATE OF username ON identities
    FOR EACH ROW EXECUTE FUNCTION prevent_username_removal();

ALTER TABLE webauthn_credentials ADD COLUMN IF NOT EXISTS label_source text NOT NULL DEFAULT 'legacy'
    CHECK (label_source IN ('legacy','email','username'));
