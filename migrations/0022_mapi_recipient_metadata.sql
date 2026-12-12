-- Recipient row IDs and additional address-book columns can exceed the old
-- single-object metadata bound. The shared per-account 64-MiB budget remains.
ALTER TABLE exchange_objects DROP CONSTRAINT exchange_objects_properties_check;
ALTER TABLE exchange_objects ADD CONSTRAINT sm_limit_exchange_property_size
 CHECK(octet_length(properties::text)<=1048576);
-- Permanent deletion must reclaim metadata quota. Immutable replacements copy
-- live metadata explicitly before removing the old native message.
CREATE FUNCTION sm_exchange_retire_properties() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.kind='message' AND NEW.deleted THEN NEW.properties='{}'::jsonb; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER sm_exchange_retire_properties BEFORE UPDATE ON exchange_objects
 FOR EACH ROW EXECUTE FUNCTION sm_exchange_retire_properties();
CREATE FUNCTION sm_exchange_retire_messages() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE exchange_objects x SET deleted=true,properties='{}'::jsonb
 FROM removed_messages m WHERE x.owner_id=m.owner_id AND x.kind='message' AND x.source_id=m.id;
 RETURN NULL;
END $$;
CREATE TRIGGER sm_exchange_retire_messages AFTER DELETE ON messages
 REFERENCING OLD TABLE AS removed_messages FOR EACH STATEMENT
 EXECUTE FUNCTION sm_exchange_retire_messages();
UPDATE exchange_objects x SET deleted=true,properties='{}'::jsonb
 WHERE kind='message' AND NOT EXISTS(SELECT 1 FROM messages m WHERE m.owner_id=x.owner_id AND m.id=x.source_id);
