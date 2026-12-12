-- A successful SaveChanges updates LocalCommitTime even when content is clean.
-- Read-status-only changes leave both this value and the content version alone.
ALTER TABLE messages ADD COLUMN mapi_committed_at TIMESTAMPTZ NOT NULL DEFAULT now();
UPDATE messages SET mapi_committed_at=mapi_modified_at;
CREATE OR REPLACE FUNCTION sm_mapi_content_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE messages m SET mapi_change_number=nextval('exchange_objects_id_seq'),
  mapi_modified_at=r.created_at,mapi_committed_at=r.created_at
 FROM(SELECT DISTINCT ON(owner_id,object_id) owner_id,object_id::uuid id,created_at
  FROM new_rows WHERE entity='Email' AND operation='updated' AND NOT read_state_only
  ORDER BY owner_id,object_id,seq DESC) r
 WHERE m.owner_id=r.owner_id AND m.id=r.id;
 RETURN NULL;
END $$;
