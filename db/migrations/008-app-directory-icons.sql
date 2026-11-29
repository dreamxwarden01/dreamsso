-- Shared app branding and self-service directory. All fetching remains manual.
CREATE TABLE IF NOT EXISTS app_icon_assets (
  asset_key text PRIMARY KEY CHECK(asset_key ~ '^[0-9a-f]{64}\.webp$'),
  content bytea NOT NULL CHECK(octet_length(content)>0 AND octet_length(content)<=262144),
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS launch_uri text;
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS description text;
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS app_icon_url text;
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS icon_asset text REFERENCES app_icon_assets(asset_key);
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS icon_generation uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS icon_status text NOT NULL DEFAULT 'idle'
  CHECK(icon_status IN('idle','refreshing','ready','failed'));
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS icon_error jsonb;
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS icon_updated_at timestamptz;
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS icon_last_attempt_at timestamptz;
-- Existing users have already landed in Account; only future registrants get
-- the first-visit welcome by default. Re-running must not reset preferences.
DO $$ BEGIN
  IF NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema()
    AND table_name='identities' AND column_name='apps_welcome_dismissed') THEN
    ALTER TABLE identities ADD COLUMN apps_welcome_dismissed boolean NOT NULL DEFAULT true;
    ALTER TABLE identities ALTER COLUMN apps_welcome_dismissed SET DEFAULT false;
  END IF;
END $$;
CREATE TABLE IF NOT EXISTS app_icon_operations (
  request_id uuid PRIMARY KEY,
  actor_sub uuid NOT NULL REFERENCES identities(sub) ON DELETE CASCADE,
  kind text NOT NULL CHECK(kind IN('single','all','remove')),
  target_client text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS app_icon_jobs (
  operation_id uuid NOT NULL REFERENCES app_icon_operations(request_id) ON DELETE CASCADE,
  client_id text NOT NULL,
  client_name text NOT NULL,
  generation uuid NOT NULL,
  source_url text,
  source_custom boolean NOT NULL,
  state text NOT NULL DEFAULT 'queued' CHECK(state IN('queued','running','ready','failed','superseded')),
  error jsonb,
  started_at timestamptz,
  finished_at timestamptz,
  PRIMARY KEY(operation_id,client_id)
);
CREATE INDEX IF NOT EXISTS app_icon_jobs_pending ON app_icon_jobs(operation_id,client_id) WHERE state='queued';
CREATE INDEX IF NOT EXISTS app_icon_jobs_client ON app_icon_jobs(client_id,generation);
