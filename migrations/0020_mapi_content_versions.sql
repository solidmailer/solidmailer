-- Read status has its own synchronization state. Outlook's content change key
-- and modification time must survive read/unread changes and journal pruning.
ALTER TABLE changes ADD COLUMN read_state_only BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE messages ADD COLUMN mapi_change_number BIGINT NOT NULL
 DEFAULT nextval('exchange_objects_id_seq')
 CHECK(mapi_change_number>0 AND mapi_change_number<281474976710656);
ALTER TABLE messages ADD COLUMN mapi_modified_at TIMESTAMPTZ NOT NULL DEFAULT now();
UPDATE messages m SET mapi_modified_at=COALESCE(
 (SELECT c.created_at FROM changes c WHERE c.seq=m.change_seq AND c.owner_id=m.owner_id),m.received_at);

CREATE FUNCTION sm_mapi_content_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE messages m SET mapi_change_number=nextval('exchange_objects_id_seq'),mapi_modified_at=r.created_at
 FROM(SELECT DISTINCT ON(owner_id,object_id) owner_id,object_id::uuid id,created_at
  FROM new_rows WHERE entity='Email' AND operation='updated' AND NOT read_state_only
  ORDER BY owner_id,object_id,seq DESC) r
 WHERE m.owner_id=r.owner_id AND m.id=r.id;
 RETURN NULL;
END $$;
CREATE TRIGGER sm_mapi_content_changes AFTER INSERT ON changes
 REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_mapi_content_changes();
