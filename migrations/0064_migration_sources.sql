-- Never persist the login, password, URL or the source data in wizard history.
CREATE TABLE migration_sources (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 owner_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
 source_key text NOT NULL, kind text NOT NULL, destination text NOT NULL,
 validity bigint, checkpoint bigint NOT NULL DEFAULT 0,
 status text NOT NULL DEFAULT 'running', problem text NOT NULL DEFAULT '',
 verified bigint NOT NULL DEFAULT 0, expected bigint NOT NULL DEFAULT 0,
 updated_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(owner_id,source_key)
);
CREATE TABLE migration_items (
 source_id uuid NOT NULL REFERENCES migration_sources ON DELETE CASCADE,
 remote_key text NOT NULL, remote_etag text NOT NULL DEFAULT '',
 local_id uuid NOT NULL, digest text NOT NULL,
 PRIMARY KEY(source_id,remote_key)
);
CREATE INDEX migration_source_recent ON migration_sources(updated_at DESC);
