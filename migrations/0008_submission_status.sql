-- Submitted messages are immutable references, not dependent on the user's
-- continued retention of the original Email object.
ALTER TABLE submissions DROP CONSTRAINT submissions_email_id_fkey;
ALTER TABLE submissions ADD COLUMN send_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE submissions ADD COLUMN undo_status TEXT NOT NULL DEFAULT 'final'
    CHECK (undo_status IN ('pending','final','canceled'));
ALTER TABLE submissions ADD COLUMN delivery_status JSONB;
ALTER TABLE submissions ADD COLUMN dsn_blob_ids UUID[] NOT NULL DEFAULT '{}';
ALTER TABLE submissions ADD COLUMN mdn_blob_ids UUID[] NOT NULL DEFAULT '{}';
CREATE INDEX submissions_owner_send ON submissions(owner_id,send_at,id);
