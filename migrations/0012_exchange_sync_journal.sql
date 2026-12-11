-- A mailbox membership journal records removals even when the Email survives in
-- another IMAP/JMAP folder. Exchange sync must not infer this from Email state.
CREATE TABLE exchange_events (
 seq BIGSERIAL PRIMARY KEY,
 owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 collection_id UUID NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN('folder','message','dav_folder','dav_item')),
 source_id UUID NOT NULL,
 public_id UUID NOT NULL,
 operation TEXT NOT NULL CHECK(operation IN('created','updated','destroyed')),
 is_read BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX exchange_events_owner_seq ON exchange_events(owner_id,seq);
CREATE INDEX exchange_events_collection ON exchange_events(owner_id,collection_id,seq);
CREATE TABLE exchange_event_states (
 owner_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 current_seq BIGINT NOT NULL DEFAULT 0,
 floor_seq BIGINT NOT NULL DEFAULT 0,
 retained BIGINT NOT NULL DEFAULT 0
);
CREATE FUNCTION sm_exchange_retain() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE total BIGINT; removed BIGINT; boundary BIGINT;
BEGIN
 INSERT INTO exchange_event_states(owner_id,current_seq,retained) VALUES(NEW.owner_id,NEW.seq,1)
 ON CONFLICT(owner_id) DO UPDATE SET current_seq=greatest(exchange_event_states.current_seq,NEW.seq),retained=exchange_event_states.retained+1 RETURNING retained INTO total;
 IF total>=110000 THEN
  WITH expired AS(DELETE FROM exchange_events WHERE seq IN(SELECT seq FROM exchange_events WHERE owner_id=NEW.owner_id ORDER BY seq LIMIT 10000) RETURNING seq)
  SELECT count(*),max(seq) INTO removed,boundary FROM expired;
  UPDATE exchange_event_states SET floor_seq=greatest(floor_seq,COALESCE(boundary,0)),retained=retained-removed WHERE owner_id=NEW.owner_id;
 END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER sm_exchange_retain AFTER INSERT ON exchange_events FOR EACH ROW EXECUTE FUNCTION sm_exchange_retain();
CREATE FUNCTION sm_exchange_record(account UUID,collection UUID,typ TEXT,source UUID,operation TEXT,seen BOOLEAN DEFAULT false) RETURNS void LANGUAGE plpgsql AS $$
DECLARE visible UUID;
BEGIN
 -- Parent-account cascade deletes must never recreate its journal or state.
 IF NOT EXISTS(SELECT 1 FROM users WHERE id=account) THEN RETURN; END IF;
 SELECT public_id INTO visible FROM exchange_objects WHERE owner_id=account AND kind=typ AND source_id=source;
 INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,is_read)
 VALUES(account,collection,typ,source,COALESCE(visible,source),operation,seen);
END $$;
CREATE FUNCTION sm_exchange_mail_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN PERFORM sm_exchange_record(OLD.owner_id,OLD.mailbox_id,'message',OLD.message_id,'destroyed');
 ELSIF TG_OP='INSERT' THEN PERFORM sm_exchange_record(NEW.owner_id,NEW.mailbox_id,'message',NEW.message_id,'created','\Seen'=ANY(NEW.flags));
 ELSIF NEW.mailbox_id<>OLD.mailbox_id OR NEW.message_id<>OLD.message_id THEN
  PERFORM sm_exchange_record(OLD.owner_id,OLD.mailbox_id,'message',OLD.message_id,'destroyed');
  PERFORM sm_exchange_record(NEW.owner_id,NEW.mailbox_id,'message',NEW.message_id,'created','\Seen'=ANY(NEW.flags));
 ELSIF NEW.flags IS DISTINCT FROM OLD.flags THEN PERFORM sm_exchange_record(NEW.owner_id,NEW.mailbox_id,'message',NEW.message_id,'updated','\Seen'=ANY(NEW.flags));
 END IF; RETURN NULL;
END $$;
CREATE TRIGGER sm_exchange_mail_changes AFTER INSERT OR DELETE OR UPDATE OF mailbox_id,message_id,flags ON mailbox_messages FOR EACH ROW EXECUTE FUNCTION sm_exchange_mail_changes();
CREATE FUNCTION sm_exchange_folder_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='DELETE' THEN PERFORM sm_exchange_record(OLD.owner_id,'00000000-0000-0000-0000-000000000000','folder',OLD.id,'destroyed');
 ELSIF TG_OP='INSERT' THEN PERFORM sm_exchange_record(NEW.owner_id,'00000000-0000-0000-0000-000000000000','folder',NEW.id,'created');
 ELSIF NEW.name IS DISTINCT FROM OLD.name OR NEW.role IS DISTINCT FROM OLD.role THEN PERFORM sm_exchange_record(NEW.owner_id,'00000000-0000-0000-0000-000000000000','folder',NEW.id,'updated');
 END IF; RETURN NULL;
END $$;
CREATE TRIGGER sm_exchange_folder_changes AFTER INSERT OR DELETE OR UPDATE OF name,role ON mailboxes FOR EACH ROW EXECUTE FUNCTION sm_exchange_folder_changes();

-- Store the typed parent UUID so deletion/moves of an entire DAV collection
-- remain observable even after the parent's path or row has disappeared.
ALTER TABLE dav_nodes ADD COLUMN exchange_parent_id UUID;
CREATE INDEX dav_exchange_parent ON dav_nodes(owner_id,exchange_parent_id) WHERE exchange_parent_id IS NOT NULL;
UPDATE dav_nodes child SET exchange_parent_id=parent.id FROM dav_nodes parent WHERE parent.owner_id=child.owner_id AND parent.path=child.parent_path AND parent.collection AND parent.content_type IN('text/calendar','text/vcard');
CREATE FUNCTION sm_exchange_dav_parent() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE parent UUID; typ TEXT;
BEGIN
 SELECT id,content_type INTO parent,typ FROM dav_nodes WHERE owner_id=NEW.owner_id AND path=substring(NEW.path from '^(.*)/[^/]*$') AND collection;
 IF typ IN('text/calendar','text/vcard') THEN NEW.exchange_parent_id=parent;
 ELSIF parent IS NOT NULL OR TG_OP='INSERT' THEN NEW.exchange_parent_id=NULL;
 ELSE NEW.exchange_parent_id=OLD.exchange_parent_id;
 END IF; RETURN NEW;
END $$;
CREATE TRIGGER sm_exchange_dav_parent BEFORE INSERT OR UPDATE OF path ON dav_nodes FOR EACH ROW EXECUTE FUNCTION sm_exchange_dav_parent();
CREATE FUNCTION sm_exchange_dav_changes() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP<>'INSERT' THEN
  IF OLD.collection AND OLD.content_type IN('text/calendar','text/vcard') THEN
   IF TG_OP='DELETE' THEN PERFORM sm_exchange_record(OLD.owner_id,'00000000-0000-0000-0000-000000000000','dav_folder',OLD.id,'destroyed'); END IF;
  ELSIF OLD.exchange_parent_id IS NOT NULL AND (TG_OP='DELETE' OR OLD.exchange_parent_id IS DISTINCT FROM NEW.exchange_parent_id) THEN
   PERFORM sm_exchange_record(OLD.owner_id,OLD.exchange_parent_id,'dav_item',OLD.id,'destroyed');
  END IF;
 END IF;
 IF TG_OP<>'DELETE' THEN
  IF NEW.collection AND NEW.content_type IN('text/calendar','text/vcard') THEN
   IF TG_OP='INSERT' THEN PERFORM sm_exchange_record(NEW.owner_id,'00000000-0000-0000-0000-000000000000','dav_folder',NEW.id,'created');
   ELSIF NEW.path IS DISTINCT FROM OLD.path OR NEW.properties IS DISTINCT FROM OLD.properties THEN PERFORM sm_exchange_record(NEW.owner_id,'00000000-0000-0000-0000-000000000000','dav_folder',NEW.id,'updated'); END IF;
  ELSIF NEW.exchange_parent_id IS NOT NULL THEN
   IF TG_OP='INSERT' THEN PERFORM sm_exchange_record(NEW.owner_id,NEW.exchange_parent_id,'dav_item',NEW.id,'created');
   ELSIF NEW.exchange_parent_id IS DISTINCT FROM OLD.exchange_parent_id THEN PERFORM sm_exchange_record(NEW.owner_id,NEW.exchange_parent_id,'dav_item',NEW.id,'created');
   ELSIF NEW.content IS DISTINCT FROM OLD.content OR NEW.path IS DISTINCT FROM OLD.path OR NEW.properties IS DISTINCT FROM OLD.properties THEN PERFORM sm_exchange_record(NEW.owner_id,NEW.exchange_parent_id,'dav_item',NEW.id,'updated'); END IF;
  END IF;
 END IF; RETURN NULL;
END $$;
CREATE TRIGGER sm_exchange_dav_changes AFTER INSERT OR DELETE OR UPDATE OF content,properties,path ON dav_nodes FOR EACH ROW EXECUTE FUNCTION sm_exchange_dav_changes();
