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

-- Repair parent IDs left behind by a former per-row subtree rename. The
-- existing version and event triggers announce each repair to native clients.
WITH repaired AS (
 UPDATE exchange_objects x SET mapi_parent_id=correct.parent
 FROM (
  SELECT f.owner_id,f.id,f.mapi_parent_id old_parent,p.id parent
  FROM mailboxes m JOIN exchange_objects f ON f.owner_id=m.owner_id
   AND f.kind='folder' AND f.source_id=m.id AND NOT f.deleted
  LEFT JOIN mailboxes parent ON parent.owner_id=m.owner_id
   AND parent.name=substring(m.name from '^(.*)/[^/]*$')
  LEFT JOIN exchange_objects p ON p.owner_id=parent.owner_id
   AND p.kind='folder' AND p.source_id=parent.id
  WHERE f.mapi_parent_id IS DISTINCT FROM p.id
 ) correct WHERE x.owner_id=correct.owner_id AND x.id=correct.id
 RETURNING x.owner_id,x.source_id,x.public_id,x.id,correct.old_parent,correct.parent
)
INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,mapi_folder,mapi_parent,mapi_old_parent,mapi_moved)
 SELECT owner_id,'00000000-0000-0000-0000-000000000000','folder',source_id,public_id,'updated',id,parent,old_parent,true
 FROM repaired;
