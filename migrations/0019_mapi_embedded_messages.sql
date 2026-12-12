-- Embedded messages are addressable MAPI objects without standalone native
-- mailbox rows. IDs share the global 48-bit sequence and survive reconnects.
CREATE TABLE mapi_embedded_messages (
 owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 root_mid BIGINT NOT NULL REFERENCES mailbox_messages(mapi_id) ON DELETE CASCADE,
 blob_id UUID NOT NULL REFERENCES blobs(id) ON DELETE CASCADE,
 message_index INTEGER NOT NULL CHECK(message_index BETWEEN 1 AND 4095),
 mapi_id BIGINT NOT NULL DEFAULT nextval('exchange_objects_id_seq')
  CHECK(mapi_id>0 AND mapi_id<281474976710656),
 PRIMARY KEY(owner_id,root_mid,blob_id,message_index),
 UNIQUE(mapi_id)
);
CREATE INDEX mapi_embedded_blob ON mapi_embedded_messages(blob_id);
CREATE INDEX mapi_embedded_root ON mapi_embedded_messages(root_mid);
CREATE FUNCTION sm_embedded_root() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND NEW IS DISTINCT FROM OLD THEN
  RAISE EXCEPTION 'embedded identity is immutable' USING ERRCODE='23503';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id AND m.owner_id=mm.owner_id
  WHERE mm.owner_id=NEW.owner_id AND mm.mapi_id=NEW.root_mid AND m.blob_id=NEW.blob_id) THEN
  RAISE EXCEPTION 'invalid embedded message owner or version' USING ERRCODE='23503';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER sm_embedded_root BEFORE INSERT OR UPDATE ON mapi_embedded_messages
 FOR EACH ROW EXECUTE FUNCTION sm_embedded_root();
ALTER TABLE account_resources ADD COLUMN embedded_count BIGINT NOT NULL DEFAULT 0
 CONSTRAINT sm_limit_embedded CHECK(embedded_count BETWEEN 0 AND 250000);

CREATE FUNCTION sm_count_embedded_messages() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE item RECORD;
BEGIN
 IF TG_OP='INSERT' THEN
  FOR item IN SELECT owner_id,count(*) delta FROM new_rows GROUP BY owner_id ORDER BY owner_id LOOP
   UPDATE account_resources SET embedded_count=embedded_count+item.delta WHERE owner_id=item.owner_id;
  END LOOP;
 ELSE
  FOR item IN SELECT owner_id,count(*) delta FROM old_rows GROUP BY owner_id ORDER BY owner_id LOOP
   UPDATE account_resources SET embedded_count=embedded_count-item.delta WHERE owner_id=item.owner_id;
  END LOOP;
 END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER sm_count_embedded_insert AFTER INSERT ON mapi_embedded_messages
 REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_embedded_messages();
CREATE TRIGGER sm_count_embedded_delete AFTER DELETE ON mapi_embedded_messages
 REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_embedded_messages();
