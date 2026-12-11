ALTER TABLE mailboxes ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0;
ALTER TABLE messages ADD COLUMN received_offset INTEGER NOT NULL DEFAULT 0 CHECK(received_offset BETWEEN -86399 AND 86399);
ALTER TABLE messages ADD COLUMN sent_at TIMESTAMPTZ;
ALTER TABLE messages ADD COLUMN has_attachment BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE messages ADD COLUMN search_text TEXT NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN sort_subject BYTEA NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN sort_from BYTEA NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN sort_to BYTEA NOT NULL DEFAULT '';
ALTER TABLE messages ADD COLUMN metadata_version SMALLINT NOT NULL DEFAULT 0;
CREATE INDEX changes_owner_entity_seq ON changes(owner_id,entity,seq);

CREATE TABLE identity_settings (
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    name TEXT,
    text_signature TEXT NOT NULL DEFAULT '',
    html_signature TEXT NOT NULL DEFAULT '',
    reply_to JSONB,
    bcc JSONB,
    PRIMARY KEY(owner_id,address)
);

-- RFC 8620 temporary uploads have their own bounded, oldest-first-evicted quota.
-- Durable pending spool data still counts against the ordinary mail quota.
CREATE OR REPLACE VIEW account_storage AS
SELECT u.id,u.quota_bytes,
    COALESCE((SELECT sum(m.size) FROM messages m WHERE m.owner_id=u.id),0)::bigint
    + COALESCE((SELECT sum(octet_length(d.content)) FROM dav_nodes d WHERE d.owner_id=u.id),0)::bigint
    + COALESCE((SELECT sum(octet_length(b.raw)) FROM blobs b
        WHERE b.id IN (SELECT q.blob_id FROM queue q WHERE q.owner_id=u.id AND q.status='pending')
        AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.owner_id=u.id AND m.blob_id=b.id)),0)::bigint AS used_bytes
FROM users u;
