-- PostgreSQL timestamps have microsecond precision, while imported FILETIMEs
-- use 100 ns units. Preserve the exact client value until a direct server edit.
ALTER TABLE messages ADD COLUMN mapi_modified_ticks BIGINT
 CHECK(mapi_modified_ticks IS NULL OR mapi_modified_ticks>=0);

CREATE FUNCTION sm_mapi_exact_time_reset() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.mapi_change_number IS DISTINCT FROM OLD.mapi_change_number THEN
  NEW.mapi_modified_ticks=NULL;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER sm_mapi_exact_time_reset BEFORE UPDATE OF mapi_change_number ON messages
 FOR EACH ROW EXECUTE FUNCTION sm_mapi_exact_time_reset();
