-- Strong v2 wire identity supplements, rather than replaces, the historical
-- domain-normalized inbox. Do not sweep this table with the v1 seven-day cache:
-- pending and manually retried notifications can outlive that window.
CREATE TABLE IF NOT EXISTS processed_events_v2_wire (
  source text NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
  id uuid NOT NULL,
  payload_digest bytea NOT NULL CHECK (octet_length(payload_digest)=32),
  accepted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (source,id)
);
