-- Generation 3 readers synthesize native-only folder history. Require their
-- exit before importing foreign folder predecessors into this database.
DO $$ BEGIN
 IF NOT pg_try_advisory_xact_lock(6002544335790233170) THEN
  RAISE EXCEPTION 'Stop other solidMailer processes before updating the database compatibility generation'
   USING ERRCODE='55000';
 END IF;
END $$;

-- Imported folder history is provider bookkeeping. Persisting its final
-- counter must not generate another counter and invalidate that same history.
CREATE OR REPLACE FUNCTION sm_mapi_folder_version() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (NEW.kind IN('folder','dav_folder') OR (NEW.kind='associated' AND NEW.properties ? 'folderRole'))
  AND ((NEW.kind<>'folder' AND NEW.change_seq IS DISTINCT FROM OLD.change_seq)
   OR NEW.properties-'mapiSync' IS DISTINCT FROM OLD.properties-'mapiSync'
   OR NEW.deleted IS DISTINCT FROM OLD.deleted OR NEW.mapi_parent_id IS DISTINCT FROM OLD.mapi_parent_id) THEN
  NEW.mapi_change_number=nextval('exchange_objects_id_seq');
  NEW.modified_at=now();
 ELSIF NEW.kind='folder' AND NEW.change_seq IS DISTINCT FROM OLD.change_seq
  AND NEW.mapi_change_number=OLD.mapi_change_number THEN
  -- Mailbox count/read changes have a JMAP sequence, but do not modify the
  -- folder's own hierarchy attributes or imported timestamp.
  NEW.modified_at=OLD.modified_at;
 END IF;
 RETURN NEW;
END $$;

-- Keep native folder versions independent of count-only JMAP sequences.
-- Folder graph batches use one MERGE statement. Its UPDATE
-- trigger can run before its INSERT trigger, so native IDs for newly created
-- parents must already exist when resolving an existing child's move.
CREATE OR REPLACE FUNCTION sm_exchange_folder_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'DELETE' THEN
  INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq)
   SELECT DISTINCT m.owner_id,'folder',m.id,m.id,m.change_seq
   FROM new_rows n JOIN users u ON u.id=n.owner_id
   JOIN mailboxes m ON m.owner_id=n.owner_id
    AND (m.id=n.id OR m.name=substring(n.name from '^(.*)/[^/]*$'))
   ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET deleted=false
    WHERE exchange_objects.deleted;
 END IF;
 IF TG_OP='INSERT' THEN
  UPDATE exchange_objects x SET mapi_parent_id=(SELECT p.id FROM mailboxes m
   JOIN exchange_objects p ON p.owner_id=m.owner_id AND p.kind='folder' AND p.source_id=m.id
   WHERE m.owner_id=n.owner_id AND m.name=substring(n.name from '^(.*)/[^/]*$'))
   FROM new_rows n WHERE x.owner_id=n.owner_id AND x.kind='folder' AND x.source_id=n.id;
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,mapi_folder,mapi_parent)
   SELECT n.owner_id,'00000000-0000-0000-0000-000000000000','folder',n.id,x.public_id,'created',x.id,x.mapi_parent_id
   FROM new_rows n JOIN users u ON u.id=n.owner_id
   JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='folder' AND x.source_id=n.id;
 ELSIF TG_OP='DELETE' THEN
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,mapi_folder,mapi_parent)
   SELECT n.owner_id,'00000000-0000-0000-0000-000000000000','folder',n.id,x.public_id,'destroyed',x.id,x.mapi_parent_id
   FROM old_rows n JOIN users u ON u.id=n.owner_id
   JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='folder' AND x.source_id=n.id;
 ELSE
  -- Only leaf-name/role changes alter this folder itself. Descendant path
  -- rewrites after an ancestor rename retain their logical parent and name.
  UPDATE exchange_objects x SET mapi_change_number=nextval('exchange_objects_id_seq'),modified_at=now()
   FROM new_rows n JOIN old_rows o USING(id)
   WHERE x.owner_id=n.owner_id AND x.kind='folder' AND x.source_id=n.id
    AND (substring(n.name from '[^/]+$') IS DISTINCT FROM substring(o.name from '[^/]+$')
     OR n.role IS DISTINCT FROM o.role);
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,mapi_folder,mapi_parent,mapi_old_parent,mapi_moved)
   SELECT n.owner_id,'00000000-0000-0000-0000-000000000000','folder',n.id,x.public_id,'updated',x.id,p.id,x.mapi_parent_id,
    p.id IS DISTINCT FROM x.mapi_parent_id
   FROM new_rows n JOIN old_rows o USING(id) JOIN users u ON u.id=n.owner_id
   JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='folder' AND x.source_id=n.id
   LEFT JOIN mailboxes parent ON parent.owner_id=n.owner_id AND parent.name=substring(n.name from '^(.*)/[^/]*$')
   LEFT JOIN exchange_objects p ON p.owner_id=parent.owner_id AND p.kind='folder' AND p.source_id=parent.id
   WHERE n.name IS DISTINCT FROM o.name OR n.role IS DISTINCT FROM o.role;
  UPDATE exchange_objects x SET mapi_parent_id=(SELECT p.id FROM mailboxes m
   JOIN exchange_objects p ON p.owner_id=m.owner_id AND p.kind='folder' AND p.source_id=m.id
   WHERE m.owner_id=n.owner_id AND m.name=substring(n.name from '^(.*)/[^/]*$'))
   FROM new_rows n WHERE x.owner_id=n.owner_id AND x.kind='folder' AND x.source_id=n.id;
 END IF; RETURN NULL;
END $$;


UPDATE database_identity SET id=gen_random_uuid() WHERE singleton;
UPDATE settings SET database_schema=4 WHERE singleton;
