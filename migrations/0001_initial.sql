CREATE TABLE settings (
    singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton),
    configured BOOLEAN NOT NULL DEFAULT false,
    database_schema INTEGER NOT NULL DEFAULT 1,
    hostname TEXT NOT NULL DEFAULT 'localhost',
    primary_domain TEXT NOT NULL DEFAULT '',
    acme_email TEXT NOT NULL DEFAULT '',
    tls_mode TEXT NOT NULL DEFAULT 'automatic' CHECK (tls_mode IN ('automatic', 'manual')),
    tls_status TEXT NOT NULL DEFAULT 'not_configured',
    tls_error TEXT,
    bootstrap_hash TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO settings (singleton) VALUES (true);

CREATE TABLE domains (
    name TEXT PRIMARY KEY,
    dkim_selector TEXT NOT NULL,
    dkim_private_key TEXT NOT NULL,
    dkim_public_key TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id UUID PRIMARY KEY,
    email TEXT NOT NULL UNIQUE CHECK (email = lower(email)),
    domain TEXT NOT NULL REFERENCES domains(name),
    display_name TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    active BOOLEAN NOT NULL DEFAULT true,
    quota_bytes BIGINT NOT NULL DEFAULT 1073741824 CHECK (quota_bytes > 0),
    change_seq BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE aliases (
    address TEXT PRIMARY KEY CHECK (address = lower(address)),
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX sessions_expiry ON sessions(expires_at);

CREATE TABLE app_passwords (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    label TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE mailboxes (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    role TEXT,
    uid_validity BIGSERIAL NOT NULL,
    uid_next BIGINT NOT NULL DEFAULT 1 CHECK (uid_next > 0),
    subscribed BOOLEAN NOT NULL DEFAULT true,
    UNIQUE (owner_id, name)
);
CREATE UNIQUE INDEX mailbox_role_unique ON mailboxes(owner_id, role) WHERE role IS NOT NULL;

CREATE TABLE blobs (
    id UUID PRIMARY KEY,
    sha256 TEXT NOT NULL UNIQUE,
    raw BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE messages (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blob_id UUID NOT NULL REFERENCES blobs(id),
    thread_id UUID NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    from_address TEXT NOT NULL DEFAULT '',
    to_addresses JSONB NOT NULL DEFAULT '[]',
    headers JSONB NOT NULL DEFAULT '{}',
    preview TEXT NOT NULL DEFAULT '',
    size BIGINT NOT NULL CHECK (size >= 0),
    message_id TEXT NOT NULL DEFAULT '',
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX messages_owner_received ON messages(owner_id, received_at DESC);
CREATE INDEX messages_owner_thread ON messages(owner_id, thread_id);
CREATE INDEX messages_owner_message_id ON messages(owner_id, message_id);

CREATE TABLE mailbox_messages (
    mailbox_id UUID NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    message_id UUID NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    uid BIGINT NOT NULL CHECK (uid > 0),
    flags TEXT[] NOT NULL DEFAULT '{}',
    recent BOOLEAN NOT NULL DEFAULT true,
    modseq BIGINT NOT NULL DEFAULT 1,
    PRIMARY KEY (mailbox_id, message_id),
    UNIQUE (mailbox_id, uid)
);
CREATE INDEX mailbox_messages_message ON mailbox_messages(message_id);

CREATE TABLE changes (
    seq BIGSERIAL PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    entity TEXT NOT NULL,
    object_id TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (operation IN ('created', 'updated', 'destroyed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX changes_owner_seq ON changes(owner_id, seq);

CREATE TABLE queue (
    id UUID PRIMARY KEY,
    owner_id UUID REFERENCES users(id) ON DELETE SET NULL,
    blob_id UUID NOT NULL REFERENCES blobs(id),
    envelope_from TEXT NOT NULL,
    recipient TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'delivered', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_until TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);
CREATE INDEX queue_due ON queue(next_attempt) WHERE status = 'pending';

CREATE TABLE dav_nodes (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    collection BOOLEAN NOT NULL DEFAULT false,
    content BYTEA NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    properties JSONB NOT NULL DEFAULT '{}',
    parent_path TEXT GENERATED ALWAYS AS (substring(path from '^(.*)/[^/]*$')) STORED,
    resource_uid TEXT,
    resource_type TEXT,
    start_at TIMESTAMPTZ,
    end_at TIMESTAMPTZ,
    search_text TEXT NOT NULL DEFAULT '',
    etag TEXT NOT NULL,
    change_seq BIGINT NOT NULL DEFAULT 0,
    modified_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (owner_id, path)
);

CREATE UNIQUE INDEX dav_uid_collection ON dav_nodes(owner_id,parent_path,resource_uid) WHERE resource_uid IS NOT NULL;
CREATE INDEX dav_parent ON dav_nodes(owner_id,parent_path);

CREATE TABLE sync_states (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    collection_id TEXT NOT NULL,
    change_seq BIGINT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT now() + interval '30 days'
);
CREATE INDEX sync_state_owner ON sync_states(owner_id, device_id);

CREATE TABLE audit_log (
    id BIGSERIAL PRIMARY KEY,
    actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
