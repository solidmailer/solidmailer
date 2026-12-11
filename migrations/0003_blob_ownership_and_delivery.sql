CREATE TABLE uploads (
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    blob_id UUID NOT NULL REFERENCES blobs(id),
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    name TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT now() + interval '1 day',
    PRIMARY KEY (owner_id,blob_id)
);
CREATE INDEX uploads_expiration ON uploads(expires_at);
CREATE INDEX messages_owner_blob ON messages(owner_id,blob_id);
ALTER TABLE messages ADD COLUMN delivery_notice_id UUID UNIQUE;

CREATE TABLE submissions (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email_id UUID REFERENCES messages(id) ON DELETE SET NULL,
    thread_id UUID NOT NULL,
    identity_address TEXT NOT NULL,
    envelope JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    change_seq BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX submissions_owner ON submissions(owner_id,created_at);
ALTER TABLE queue ADD COLUMN submission_id UUID REFERENCES submissions(id) ON DELETE SET NULL;
CREATE INDEX queue_submission ON queue(submission_id);
ALTER TABLE queue ADD COLUMN notification_pending BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE queue ADD COLUMN lease_token UUID;
ALTER TABLE queue ADD COLUMN notification_next_at TIMESTAMPTZ;
CREATE INDEX queue_notices ON queue(notification_next_at) WHERE notification_pending;
-- Retain delivery metadata after completion, without retaining its MIME payload.
ALTER TABLE queue ALTER COLUMN blob_id DROP NOT NULL;
UPDATE queue SET blob_id=NULL WHERE status<>'pending';

-- Every message copy consumes its logical size. Uploads and queued payloads
-- consume additional bytes only when this account has no message for that blob.
-- This keeps deletion and import atomic without charging a queued Sent copy twice.
CREATE VIEW account_storage AS
SELECT u.id,u.quota_bytes,
    COALESCE((SELECT sum(m.size) FROM messages m WHERE m.owner_id=u.id),0)::bigint
    + COALESCE((SELECT sum(octet_length(d.content)) FROM dav_nodes d WHERE d.owner_id=u.id),0)::bigint
    + COALESCE((SELECT sum(octet_length(b.raw)) FROM blobs b
        WHERE b.id IN (
            SELECT q.blob_id FROM queue q WHERE q.owner_id=u.id AND q.status='pending'
            UNION
            SELECT a.blob_id FROM uploads a WHERE a.owner_id=u.id AND a.expires_at>now()
        ) AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.owner_id=u.id AND m.blob_id=b.id)),0)::bigint AS used_bytes
FROM users u;
