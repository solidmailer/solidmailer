ALTER TABLE sessions ADD COLUMN device uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    ADD COLUMN agent text NOT NULL DEFAULT '',
    ADD COLUMN peer inet,
    ADD COLUMN last_seen timestamptz NOT NULL DEFAULT now();
CREATE INDEX sessions_owner ON sessions(owner_id);
CREATE TABLE mail_factors (
    owner_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE,
    seed bytea NOT NULL,
    last_step bigint NOT NULL DEFAULT -1,
    pending_until timestamptz,
    enrolled_by uuid
);
CREATE TABLE mail_logins (
    device uuid PRIMARY KEY,
    owner_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    agent text NOT NULL,
    peer inet NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX recent_logins ON mail_logins(owner_id,created_at DESC);
