-- MIME-derived search data belongs to immutable blobs. A message delivered to
-- many local accounts must not store another full body index for each recipient.
CREATE TABLE blob_mail_index (
    blob_id UUID PRIMARY KEY REFERENCES blobs(id) ON DELETE CASCADE,
    version SMALLINT NOT NULL,
    sent_at TIMESTAMPTZ,
    has_attachment BOOLEAN NOT NULL,
    search_text TEXT NOT NULL,
    search_fields JSONB NOT NULL,
    sort_subject BYTEA NOT NULL,
    sort_from BYTEA NOT NULL,
    sort_to BYTEA NOT NULL
);
INSERT INTO blob_mail_index(blob_id,version,sent_at,has_attachment,search_text,search_fields,sort_subject,sort_from,sort_to)
SELECT DISTINCT ON(blob_id) blob_id,metadata_version,sent_at,has_attachment,search_text,search_fields,sort_subject,sort_from,sort_to
FROM messages ORDER BY blob_id,metadata_version DESC;
ALTER TABLE messages DROP COLUMN metadata_version,DROP COLUMN sent_at,DROP COLUMN has_attachment,DROP COLUMN search_text,DROP COLUMN search_fields,DROP COLUMN sort_subject,DROP COLUMN sort_from,DROP COLUMN sort_to;
-- Prepublication storage/quota changes are incompatible with private generation
-- 1 candidates. The first public release starts generation 2; refuse unsafe
-- automatic rollback across this boundary.
UPDATE settings SET database_schema=2 WHERE singleton;
