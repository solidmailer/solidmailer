-- Aggregate bulk mutations using transition tables. Repeated updates of one
-- counter tuple from row triggers create long MVCC chains during large imports.
DROP TRIGGER sm_count_messages ON messages;
DROP TRIGGER sm_count_memberships ON mailbox_messages;
DROP TRIGGER sm_count_dav ON dav_nodes;
DROP TRIGGER sm_count_exchange ON exchange_objects;
CREATE FUNCTION sm_count_resources_statement() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_TABLE_NAME='messages' THEN
  IF TG_OP='INSERT' THEN UPDATE account_resources a SET message_count=a.message_count+r.delta FROM(SELECT owner_id,count(*) delta FROM new_rows GROUP BY owner_id) r WHERE a.owner_id=r.owner_id;
  ELSE UPDATE account_resources a SET message_count=a.message_count-r.delta FROM(SELECT owner_id,count(*) delta FROM old_rows GROUP BY owner_id) r WHERE a.owner_id=r.owner_id; END IF;
 ELSIF TG_TABLE_NAME='mailbox_messages' THEN
  IF TG_OP='INSERT' THEN UPDATE account_resources a SET membership_count=a.membership_count+r.delta FROM(SELECT owner_id,count(*) delta FROM new_rows GROUP BY owner_id) r WHERE a.owner_id=r.owner_id;
  ELSE UPDATE account_resources a SET membership_count=a.membership_count-r.delta FROM(SELECT owner_id,count(*) delta FROM old_rows GROUP BY owner_id) r WHERE a.owner_id=r.owner_id; END IF;
 ELSIF TG_TABLE_NAME='dav_nodes' THEN
  IF TG_OP='INSERT' THEN UPDATE account_resources a SET dav_count=a.dav_count+r.delta,dav_property_bytes=a.dav_property_bytes+r.bytes FROM(SELECT owner_id,count(*) delta,sum(octet_length(properties::text)) bytes FROM new_rows GROUP BY owner_id) r WHERE a.owner_id=r.owner_id;
  ELSIF TG_OP='DELETE' THEN UPDATE account_resources a SET dav_count=a.dav_count-r.delta,dav_property_bytes=a.dav_property_bytes-r.bytes FROM(SELECT owner_id,count(*) delta,sum(octet_length(properties::text)) bytes FROM old_rows GROUP BY owner_id) r WHERE a.owner_id=r.owner_id;
  ELSE UPDATE account_resources a SET dav_property_bytes=a.dav_property_bytes+r.bytes FROM(SELECT n.owner_id,sum(octet_length(n.properties::text)-octet_length(o.properties::text)) bytes FROM new_rows n JOIN old_rows o USING(id) WHERE n.properties IS DISTINCT FROM o.properties GROUP BY n.owner_id) r WHERE a.owner_id=r.owner_id; END IF;
 ELSE
  IF TG_OP='INSERT' THEN UPDATE account_resources a SET exchange_count=a.exchange_count+r.delta,exchange_property_bytes=a.exchange_property_bytes+r.bytes FROM(SELECT owner_id,count(*) delta,sum(octet_length(properties::text)) bytes FROM new_rows GROUP BY owner_id) r WHERE a.owner_id=r.owner_id;
  ELSIF TG_OP='DELETE' THEN UPDATE account_resources a SET exchange_count=a.exchange_count-r.delta,exchange_property_bytes=a.exchange_property_bytes-r.bytes FROM(SELECT owner_id,count(*) delta,sum(octet_length(properties::text)) bytes FROM old_rows GROUP BY owner_id) r WHERE a.owner_id=r.owner_id;
  ELSE UPDATE account_resources a SET exchange_property_bytes=a.exchange_property_bytes+r.bytes FROM(SELECT n.owner_id,sum(octet_length(n.properties::text)-octet_length(o.properties::text)) bytes FROM new_rows n JOIN old_rows o USING(id) WHERE n.properties IS DISTINCT FROM o.properties GROUP BY n.owner_id) r WHERE a.owner_id=r.owner_id; END IF;
 END IF; RETURN NULL;
END $$;
CREATE TRIGGER sm_count_insert AFTER INSERT ON messages REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_resources_statement();
CREATE TRIGGER sm_count_delete AFTER DELETE ON messages REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_resources_statement();
CREATE TRIGGER sm_count_insert AFTER INSERT ON mailbox_messages REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_resources_statement();
CREATE TRIGGER sm_count_delete AFTER DELETE ON mailbox_messages REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_resources_statement();
CREATE TRIGGER sm_count_insert AFTER INSERT ON dav_nodes REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_resources_statement();
CREATE TRIGGER sm_count_delete AFTER DELETE ON dav_nodes REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_resources_statement();
CREATE TRIGGER sm_count_update AFTER UPDATE ON dav_nodes REFERENCING NEW TABLE AS new_rows OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_resources_statement();
CREATE TRIGGER sm_count_insert AFTER INSERT ON exchange_objects REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_resources_statement();
CREATE TRIGGER sm_count_delete AFTER DELETE ON exchange_objects REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_resources_statement();
CREATE TRIGGER sm_count_update AFTER UPDATE ON exchange_objects REFERENCING NEW TABLE AS new_rows OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_count_resources_statement();

DROP TRIGGER sm_retain_changes ON changes;
CREATE OR REPLACE FUNCTION sm_retain_changes() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE item RECORD; total BIGINT; removed BIGINT; boundary BIGINT;
BEGIN
 FOR item IN SELECT owner_id,entity,max(seq) latest,COALESCE(max(seq) FILTER(WHERE operation='created'),0) created,count(*) delta FROM new_rows GROUP BY owner_id,entity ORDER BY owner_id,entity LOOP
  INSERT INTO entity_states(owner_id,entity,current_seq,created_seq,retained) VALUES(item.owner_id,item.entity,item.latest,item.created,item.delta)
  ON CONFLICT(owner_id,entity) DO UPDATE SET current_seq=greatest(entity_states.current_seq,EXCLUDED.current_seq),created_seq=greatest(entity_states.created_seq,EXCLUDED.created_seq),retained=entity_states.retained+EXCLUDED.retained RETURNING retained INTO total;
  IF total>=110000 THEN
   WITH expired AS(DELETE FROM changes WHERE seq IN(SELECT seq FROM changes WHERE owner_id=item.owner_id AND entity=item.entity ORDER BY seq LIMIT (total-100000)) RETURNING seq)
   SELECT count(*),max(seq) INTO removed,boundary FROM expired;
   UPDATE entity_states SET floor_seq=greatest(floor_seq,COALESCE(boundary,0)),retained=retained-removed WHERE owner_id=item.owner_id AND entity=item.entity;
  END IF;
 END LOOP;
 UPDATE messages m SET change_seq=r.seq FROM(SELECT owner_id,object_id::uuid id,max(seq) seq FROM new_rows WHERE entity='Email' GROUP BY owner_id,object_id) r WHERE m.owner_id=r.owner_id AND m.id=r.id;
 UPDATE mailboxes m SET change_seq=r.seq FROM(SELECT owner_id,object_id::uuid id,max(seq) seq FROM new_rows WHERE entity='Mailbox' GROUP BY owner_id,object_id) r WHERE m.owner_id=r.owner_id AND m.id=r.id;
 UPDATE exchange_objects x SET change_seq=r.seq,deleted=(r.operation='destroyed'),modified_at=now()
 FROM(SELECT DISTINCT ON(owner_id,entity,object_id) owner_id,CASE WHEN entity='Email' THEN 'message' ELSE 'folder' END kind,object_id::uuid source_id,seq,operation FROM new_rows WHERE entity IN('Email','Mailbox') ORDER BY owner_id,entity,object_id,seq DESC) r
 WHERE x.owner_id=r.owner_id AND x.kind=r.kind AND x.source_id=r.source_id;
 RETURN NULL;
END $$;
CREATE TRIGGER sm_retain_changes AFTER INSERT ON changes REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_retain_changes();

DROP TRIGGER sm_exchange_retain ON exchange_events;
CREATE OR REPLACE FUNCTION sm_exchange_retain() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE item RECORD; total BIGINT; removed BIGINT; boundary BIGINT;
BEGIN
 FOR item IN SELECT owner_id,max(seq) latest,count(*) delta FROM new_rows GROUP BY owner_id ORDER BY owner_id LOOP
  INSERT INTO exchange_event_states(owner_id,current_seq,retained) VALUES(item.owner_id,item.latest,item.delta)
  ON CONFLICT(owner_id) DO UPDATE SET current_seq=greatest(exchange_event_states.current_seq,EXCLUDED.current_seq),retained=exchange_event_states.retained+EXCLUDED.retained RETURNING retained INTO total;
  IF total>=110000 THEN
   WITH expired AS(DELETE FROM exchange_events WHERE seq IN(SELECT seq FROM exchange_events WHERE owner_id=item.owner_id ORDER BY seq LIMIT (total-100000)) RETURNING seq)
   SELECT count(*),max(seq) INTO removed,boundary FROM expired;
   UPDATE exchange_event_states SET floor_seq=greatest(floor_seq,COALESCE(boundary,0)),retained=retained-removed WHERE owner_id=item.owner_id;
  END IF;
 END LOOP; RETURN NULL;
END $$;
CREATE TRIGGER sm_exchange_retain AFTER INSERT ON exchange_events REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_exchange_retain();

DROP TRIGGER sm_exchange_mail_changes ON mailbox_messages;
CREATE OR REPLACE FUNCTION sm_exchange_mail_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,is_read)
  SELECT n.owner_id,n.mailbox_id,'message',n.message_id,COALESCE(x.public_id,n.message_id),'created','\Seen'=ANY(n.flags) FROM new_rows n JOIN users u ON u.id=n.owner_id LEFT JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='message' AND x.source_id=n.message_id;
 ELSIF TG_OP='DELETE' THEN
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation)
  SELECT n.owner_id,n.mailbox_id,'message',n.message_id,COALESCE(x.public_id,n.message_id),'destroyed' FROM old_rows n JOIN users u ON u.id=n.owner_id LEFT JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='message' AND x.source_id=n.message_id;
 ELSE
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,is_read)
  SELECT r.owner_id,r.mailbox_id,'message',r.message_id,COALESCE(x.public_id,r.message_id),r.operation,r.seen FROM(
   SELECT o.owner_id,o.mailbox_id,o.message_id,'destroyed'::text operation,false seen FROM old_rows o LEFT JOIN new_rows n ON n.mailbox_id=o.mailbox_id AND n.message_id=o.message_id WHERE n.message_id IS NULL
   UNION ALL SELECT n.owner_id,n.mailbox_id,n.message_id,'created','\Seen'=ANY(n.flags) FROM new_rows n LEFT JOIN old_rows o ON o.mailbox_id=n.mailbox_id AND o.message_id=n.message_id WHERE o.message_id IS NULL
   UNION ALL SELECT n.owner_id,n.mailbox_id,n.message_id,'updated','\Seen'=ANY(n.flags) FROM new_rows n JOIN old_rows o ON o.mailbox_id=n.mailbox_id AND o.message_id=n.message_id WHERE n.flags IS DISTINCT FROM o.flags
  ) r JOIN users u ON u.id=r.owner_id LEFT JOIN exchange_objects x ON x.owner_id=r.owner_id AND x.kind='message' AND x.source_id=r.message_id;
 END IF; RETURN NULL;
END $$;
CREATE TRIGGER sm_exchange_mail_insert AFTER INSERT ON mailbox_messages REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_exchange_mail_changes();
CREATE TRIGGER sm_exchange_mail_delete AFTER DELETE ON mailbox_messages REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_exchange_mail_changes();
CREATE TRIGGER sm_exchange_mail_update AFTER UPDATE ON mailbox_messages REFERENCING NEW TABLE AS new_rows OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_exchange_mail_changes();

DROP TRIGGER sm_exchange_folder_changes ON mailboxes;
CREATE OR REPLACE FUNCTION sm_exchange_folder_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation)
  SELECT n.owner_id,'00000000-0000-0000-0000-000000000000','folder',n.id,COALESCE(x.public_id,n.id),'created' FROM new_rows n JOIN users u ON u.id=n.owner_id LEFT JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='folder' AND x.source_id=n.id;
 ELSIF TG_OP='DELETE' THEN
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation)
  SELECT n.owner_id,'00000000-0000-0000-0000-000000000000','folder',n.id,COALESCE(x.public_id,n.id),'destroyed' FROM old_rows n JOIN users u ON u.id=n.owner_id LEFT JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='folder' AND x.source_id=n.id;
 ELSE
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation)
  SELECT n.owner_id,'00000000-0000-0000-0000-000000000000','folder',n.id,COALESCE(x.public_id,n.id),'updated' FROM new_rows n JOIN old_rows o USING(id) JOIN users u ON u.id=n.owner_id LEFT JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='folder' AND x.source_id=n.id WHERE n.name IS DISTINCT FROM o.name OR n.role IS DISTINCT FROM o.role;
 END IF; RETURN NULL;
END $$;
CREATE TRIGGER sm_exchange_folder_insert AFTER INSERT ON mailboxes REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_exchange_folder_changes();
CREATE TRIGGER sm_exchange_folder_delete AFTER DELETE ON mailboxes REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_exchange_folder_changes();
CREATE TRIGGER sm_exchange_folder_update AFTER UPDATE ON mailboxes REFERENCING NEW TABLE AS new_rows OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_exchange_folder_changes();

DROP TRIGGER sm_exchange_dav_changes ON dav_nodes;
CREATE OR REPLACE FUNCTION sm_exchange_dav_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='INSERT' THEN
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation)
  SELECT n.owner_id,CASE WHEN n.collection THEN '00000000-0000-0000-0000-000000000000'::uuid ELSE n.exchange_parent_id END,CASE WHEN n.collection THEN 'dav_folder' ELSE 'dav_item' END,n.id,COALESCE(x.public_id,n.id),'created'
  FROM new_rows n JOIN users u ON u.id=n.owner_id LEFT JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.source_id=n.id AND x.kind=CASE WHEN n.collection THEN 'dav_folder' ELSE 'dav_item' END
  WHERE (n.collection AND n.content_type IN('text/calendar','text/vcard')) OR (NOT n.collection AND n.exchange_parent_id IS NOT NULL);
 ELSIF TG_OP='DELETE' THEN
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation)
  SELECT n.owner_id,CASE WHEN n.collection THEN '00000000-0000-0000-0000-000000000000'::uuid ELSE n.exchange_parent_id END,CASE WHEN n.collection THEN 'dav_folder' ELSE 'dav_item' END,n.id,COALESCE(x.public_id,n.id),'destroyed'
  FROM old_rows n JOIN users u ON u.id=n.owner_id LEFT JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.source_id=n.id AND x.kind=CASE WHEN n.collection THEN 'dav_folder' ELSE 'dav_item' END
  WHERE (n.collection AND n.content_type IN('text/calendar','text/vcard')) OR (NOT n.collection AND n.exchange_parent_id IS NOT NULL);
 ELSE
  WITH before AS(SELECT *,CASE WHEN collection THEN '00000000-0000-0000-0000-000000000000'::uuid ELSE exchange_parent_id END parent,CASE WHEN collection THEN 'dav_folder' ELSE 'dav_item' END kind,(collection AND content_type IN('text/calendar','text/vcard')) OR (NOT collection AND exchange_parent_id IS NOT NULL) visible FROM old_rows),
  after AS(SELECT *,CASE WHEN collection THEN '00000000-0000-0000-0000-000000000000'::uuid ELSE exchange_parent_id END parent,CASE WHEN collection THEN 'dav_folder' ELSE 'dav_item' END kind,(collection AND content_type IN('text/calendar','text/vcard')) OR (NOT collection AND exchange_parent_id IS NOT NULL) visible FROM new_rows),
  events AS(
   SELECT o.owner_id,o.parent,o.kind,o.id,'destroyed'::text operation FROM before o JOIN after n USING(id) WHERE o.visible AND (NOT n.visible OR n.parent IS DISTINCT FROM o.parent OR n.kind<>o.kind)
   UNION ALL SELECT n.owner_id,n.parent,n.kind,n.id,'created' FROM after n JOIN before o USING(id) WHERE n.visible AND (NOT o.visible OR n.parent IS DISTINCT FROM o.parent OR n.kind<>o.kind)
   UNION ALL SELECT n.owner_id,n.parent,n.kind,n.id,'updated' FROM after n JOIN before o USING(id) WHERE n.visible AND o.visible AND n.parent IS NOT DISTINCT FROM o.parent AND n.kind=o.kind AND (n.path IS DISTINCT FROM o.path OR n.properties IS DISTINCT FROM o.properties OR n.content IS DISTINCT FROM o.content)
  )
  INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation)
  SELECT r.owner_id,r.parent,r.kind,r.id,COALESCE(x.public_id,r.id),r.operation FROM events r JOIN users u ON u.id=r.owner_id LEFT JOIN exchange_objects x ON x.owner_id=r.owner_id AND x.kind=r.kind AND x.source_id=r.id;
 END IF; RETURN NULL;
END $$;
CREATE TRIGGER sm_exchange_dav_insert AFTER INSERT ON dav_nodes REFERENCING NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_exchange_dav_changes();
CREATE TRIGGER sm_exchange_dav_delete AFTER DELETE ON dav_nodes REFERENCING OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_exchange_dav_changes();
CREATE TRIGGER sm_exchange_dav_update AFTER UPDATE ON dav_nodes REFERENCING NEW TABLE AS new_rows OLD TABLE AS old_rows FOR EACH STATEMENT EXECUTE FUNCTION sm_exchange_dav_changes();
