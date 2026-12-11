CREATE TABLE dav_locks (
    token UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    deep BOOLEAN NOT NULL,
    shared BOOLEAN NOT NULL,
    owner_xml TEXT NOT NULL DEFAULT '',
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX dav_locks_owner ON dav_locks(owner_id);
