SET LOCAL lock_timeout='5s';

-- Logout is terminal for one RP and one master session. Retain the pair
-- until the session expires so an old receipt cannot evict the next login.
CREATE TABLE IF NOT EXISTS rp_retired_sessions (
    sid uuid NOT NULL REFERENCES sessions(sid) ON DELETE CASCADE,
    client_id text NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    PRIMARY KEY(sid, client_id)
);
CREATE INDEX IF NOT EXISTS idx_rp_retired_client ON rp_retired_sessions (client_id);
