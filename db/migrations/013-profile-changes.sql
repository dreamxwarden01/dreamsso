-- Deploy with the profile event consumers in a maintenance window.
SET LOCAL lock_timeout='5s';

ALTER TABLE identities ADD COLUMN IF NOT EXISTS profile_revision bigint NOT NULL DEFAULT 0
    CHECK (profile_revision >= 0);

-- Issued claims reflect the exact spelling of the two citext identifiers.
-- Advance once per real change of a profile snapshot, independently of roles.
CREATE OR REPLACE FUNCTION advance_profile_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.profile_revision IS DISTINCT FROM 0::bigint THEN
      RAISE EXCEPTION 'profile_revision_is_managed' USING ERRCODE='23514';
    END IF;
  ELSIF NEW.profile_revision IS DISTINCT FROM OLD.profile_revision THEN
    RAISE EXCEPTION 'profile_revision_is_managed' USING ERRCODE='23514';
  ELSIF NEW.username::text IS DISTINCT FROM OLD.username::text
     OR NEW.display_name IS DISTINCT FROM OLD.display_name
     OR NEW.avatar IS DISTINCT FROM OLD.avatar
     OR NEW.email::text IS DISTINCT FROM OLD.email::text
     OR NEW.email_verified IS DISTINCT FROM OLD.email_verified THEN
    NEW.profile_revision := OLD.profile_revision + 1;
  END IF;
  RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER trg_identity_profile_revision BEFORE INSERT OR UPDATE ON identities
    FOR EACH ROW EXECUTE FUNCTION advance_profile_revision();

-- Successful code redemptions survive logout. This records only the two
-- profile scopes, never a session, bearer token or permission to sign in.
CREATE TABLE IF NOT EXISTS rp_login_history (
    user_sub uuid NOT NULL REFERENCES identities(sub) ON DELETE CASCADE,
    client_id text NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    granted_scopes text[] NOT NULL DEFAULT '{}'
      CHECK (granted_scopes IN ('{}'::text[], '{profile}', '{email}', '{profile,email}')),
    PRIMARY KEY(user_sub, client_id)
);
CREATE INDEX IF NOT EXISTS idx_rp_login_history_client ON rp_login_history(client_id, user_sub);

-- Pre-upgrade participation survives only while the session does. The arrays
-- and retired pairs do not attest which scopes were issued. Never infer a
-- profile grant from today's registration, old role assignments or logouts.
INSERT INTO rp_login_history(user_sub,client_id)
SELECT s.user_sub, c.client_id FROM sessions s
  CROSS JOIN LATERAL unnest(s.clients) AS participant(client_id)
  JOIN oauth_clients c ON c.client_id=participant.client_id
 WHERE NOT c.is_system AND s.created_at >= c.created_at
UNION
SELECT s.user_sub, c.client_id FROM rp_retired_sessions r
  JOIN sessions s ON s.sid=r.sid
  JOIN oauth_clients c ON c.client_id=r.client_id
 WHERE NOT c.is_system
ON CONFLICT DO NOTHING;
