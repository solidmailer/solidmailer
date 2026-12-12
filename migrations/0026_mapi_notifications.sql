-- Native notification IDs must survive deletion of a mailbox membership. The
-- message's exchange_objects ID is not the ID of its copy in each mailbox.
ALTER TABLE exchange_events
 ADD COLUMN mapi_folder BIGINT CHECK(mapi_folder>0 AND mapi_folder<281474976710656),
 ADD COLUMN mapi_mid BIGINT CHECK(mapi_mid>0 AND mapi_mid<281474976710656),
 ADD COLUMN mapi_parent BIGINT CHECK(mapi_parent>0 AND mapi_parent<281474976710656),
 ADD COLUMN mapi_old_parent BIGINT CHECK(mapi_old_parent>0 AND mapi_old_parent<281474976710656),
 ADD COLUMN mapi_moved BOOLEAN NOT NULL DEFAULT false,
 ADD COLUMN mapi_new_mail BOOLEAN NOT NULL DEFAULT false,
 ADD COLUMN mapi_operation TEXT CHECK(mapi_operation IN('created','updated','destroyed')),
 ADD COLUMN mapi_flags INTEGER NOT NULL DEFAULT 0;
ALTER TABLE exchange_objects ADD COLUMN mapi_parent_id BIGINT
 CHECK(mapi_parent_id>0 AND mapi_parent_id<281474976710656);

-- Eager mail-folder mappings allow non-MAPI writers to journal usable IDs before
-- the next hierarchy read. Existing IDs and historical sync tokens are retained.
INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq)
 SELECT owner_id,'folder',id,id,change_seq FROM mailboxes
 ON CONFLICT(owner_id,kind,source_id) DO NOTHING;
UPDATE exchange_objects x SET mapi_parent_id=p.id
 FROM mailboxes m JOIN mailboxes parent ON parent.owner_id=m.owner_id
  AND parent.name=substring(m.name from '^(.*)/[^/]*$')
 JOIN exchange_objects p ON p.owner_id=parent.owner_id AND p.kind='folder' AND p.source_id=parent.id
 WHERE x.owner_id=m.owner_id AND x.kind='folder' AND x.source_id=m.id;

CREATE OR REPLACE FUNCTION sm_exchange_mail_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,is_read,mapi_folder,mapi_mid,mapi_flags)
  SELECT n.owner_id,n.mailbox_id,'message',n.message_id,COALESCE(x.public_id,n.message_id),'created','\Seen'=ANY(n.flags),f.id,n.mapi_id,
   CASE WHEN '\Seen'=ANY(n.flags) THEN 1 ELSE 0 END+CASE WHEN '\Draft'=ANY(n.flags) THEN 8 ELSE 0 END
  FROM new_rows n JOIN users u ON u.id=n.owner_id
  JOIN exchange_objects f ON f.owner_id=n.owner_id AND f.kind='folder' AND f.source_id=n.mailbox_id
  LEFT JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='message' AND x.source_id=n.message_id;
 ELSIF TG_OP='DELETE' THEN
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,mapi_folder,mapi_mid)
  SELECT n.owner_id,n.mailbox_id,'message',n.message_id,COALESCE(x.public_id,n.message_id),'destroyed',f.id,n.mapi_id
  FROM old_rows n JOIN users u ON u.id=n.owner_id
  JOIN exchange_objects f ON f.owner_id=n.owner_id AND f.kind='folder' AND f.source_id=n.mailbox_id
  LEFT JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='message' AND x.source_id=n.message_id;
 ELSE
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,is_read,mapi_folder,mapi_mid,mapi_flags)
  SELECT r.owner_id,r.mailbox_id,'message',r.message_id,COALESCE(x.public_id,r.message_id),r.operation,r.seen,f.id,r.mapi_id,r.flags FROM(
   SELECT o.owner_id,o.mailbox_id,o.message_id,o.mapi_id,'destroyed'::text operation,false seen,0 flags
    FROM old_rows o LEFT JOIN new_rows n ON n.mailbox_id=o.mailbox_id AND n.message_id=o.message_id WHERE n.message_id IS NULL
   UNION ALL SELECT n.owner_id,n.mailbox_id,n.message_id,n.mapi_id,'created','\Seen'=ANY(n.flags),
    CASE WHEN '\Seen'=ANY(n.flags) THEN 1 ELSE 0 END+CASE WHEN '\Draft'=ANY(n.flags) THEN 8 ELSE 0 END
    FROM new_rows n LEFT JOIN old_rows o ON o.mailbox_id=n.mailbox_id AND o.message_id=n.message_id WHERE o.message_id IS NULL
   UNION ALL SELECT n.owner_id,n.mailbox_id,n.message_id,n.mapi_id,'updated','\Seen'=ANY(n.flags),
    CASE WHEN '\Seen'=ANY(n.flags) THEN 1 ELSE 0 END+CASE WHEN '\Draft'=ANY(n.flags) THEN 8 ELSE 0 END
    FROM new_rows n JOIN old_rows o ON o.mailbox_id=n.mailbox_id AND o.message_id=n.message_id WHERE n.flags IS DISTINCT FROM o.flags
  ) r JOIN users u ON u.id=r.owner_id
  JOIN exchange_objects f ON f.owner_id=r.owner_id AND f.kind='folder' AND f.source_id=r.mailbox_id
  LEFT JOIN exchange_objects x ON x.owner_id=r.owner_id AND x.kind='message' AND x.source_id=r.message_id;
 END IF; RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION sm_exchange_folder_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq)
   SELECT n.owner_id,'folder',n.id,n.id,n.change_seq FROM new_rows n JOIN users u ON u.id=n.owner_id
   ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET deleted=false;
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

-- Content edits can originate in JMAP, IMAP or EWS without changing membership
-- flags. Record all live views, including the view-specific native message ID.
CREATE FUNCTION sm_mapi_content_events() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,is_read,mapi_folder,mapi_mid)
 SELECT r.owner_id,mm.mailbox_id,'message',r.id,COALESCE(x.public_id,r.id),'updated','\Seen'=ANY(mm.flags),f.id,mm.mapi_id
 FROM(SELECT DISTINCT owner_id,object_id::uuid id FROM new_rows
  WHERE entity='Email' AND operation='updated' AND NOT read_state_only) r
 JOIN mailbox_messages mm ON mm.owner_id=r.owner_id AND mm.message_id=r.id
 JOIN exchange_objects f ON f.owner_id=mm.owner_id AND f.kind='folder' AND f.source_id=mm.mailbox_id
 LEFT JOIN exchange_objects x ON x.owner_id=r.owner_id AND x.kind='message' AND x.source_id=r.id;
 RETURN NULL;
END $$;
CREATE TRIGGER sm_mapi_content_events AFTER INSERT ON changes
 REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_mapi_content_events();
