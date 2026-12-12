-- Sync change numbers share the same 48-bit allocator as native object IDs.
-- Their lifetime is independent of the bounded JMAP/Exchange event journals.
ALTER TABLE exchange_objects ADD COLUMN mapi_change_number BIGINT NOT NULL
 DEFAULT nextval('exchange_objects_id_seq')
 CHECK(mapi_change_number>0 AND mapi_change_number<281474976710656);
ALTER TABLE mailbox_messages ADD COLUMN mapi_read_number BIGINT NOT NULL
 DEFAULT nextval('exchange_objects_id_seq')
 CHECK(mapi_read_number>0 AND mapi_read_number<281474976710656);

CREATE FUNCTION sm_mapi_folder_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.kind IN('folder','dav_folder') OR (NEW.kind='associated' AND NEW.properties ? 'folderRole'))
  AND (NEW.change_seq IS DISTINCT FROM OLD.change_seq OR NEW.properties IS DISTINCT FROM OLD.properties
   OR NEW.deleted IS DISTINCT FROM OLD.deleted OR NEW.mapi_parent_id IS DISTINCT FROM OLD.mapi_parent_id) THEN
  NEW.mapi_change_number=nextval('exchange_objects_id_seq');
  NEW.modified_at=now();
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER sm_mapi_folder_version BEFORE UPDATE ON exchange_objects
 FOR EACH ROW EXECUTE FUNCTION sm_mapi_folder_version();

CREATE FUNCTION sm_mapi_read_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF ('\Seen'=ANY(NEW.flags)) IS DISTINCT FROM ('\Seen'=ANY(OLD.flags)) THEN
  NEW.mapi_read_number=nextval('exchange_objects_id_seq');
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER sm_mapi_read_version BEFORE UPDATE OF flags ON mailbox_messages
 FOR EACH ROW EXECUTE FUNCTION sm_mapi_read_version();

-- Adding/removing a child also changes its parent's hierarchy properties. This
-- covers virtual IPM and real parents without relying on an IMAP/JMAP rename.
CREATE FUNCTION sm_mapi_parent_versions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 WITH parents AS (
  SELECT owner_id,mapi_parent parent FROM new_rows
   WHERE (kind='folder' AND (operation IN('created','destroyed') OR mapi_moved))
    OR (kind='dav_folder' AND operation IN('created','destroyed'))
  UNION SELECT owner_id,mapi_old_parent FROM new_rows WHERE kind='folder' AND mapi_moved
 ), affected AS (
  SELECT x.owner_id,x.id FROM parents p JOIN exchange_objects x ON x.owner_id=p.owner_id
   AND ((p.parent IS NOT NULL AND x.id=p.parent)
    OR (p.parent IS NULL AND x.kind='associated' AND x.properties->>'folderRole'='ipm'))
 )
 UPDATE exchange_objects x SET mapi_change_number=nextval('exchange_objects_id_seq'),modified_at=now()
 FROM affected a WHERE x.owner_id=a.owner_id AND x.id=a.id;
 RETURN NULL;
END $$;
CREATE TRIGGER sm_mapi_parent_versions AFTER INSERT ON exchange_events
 REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_mapi_parent_versions();
