CREATE TABLE management_access (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL DEFAULT false,
    username text NOT NULL DEFAULT '',
    password_hash text,
    version uuid NOT NULL DEFAULT gen_random_uuid(),
    CHECK (NOT enabled OR (username <> '' AND password_hash IS NOT NULL))
);

INSERT INTO management_access (singleton) VALUES (true);

CREATE TABLE management_access_sessions (
    token_hash text PRIMARY KEY,
    access_version uuid NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE INDEX management_access_sessions_expiry ON management_access_sessions (expires_at);
