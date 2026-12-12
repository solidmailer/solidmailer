-- Runtime admission must not depend on a table used by ordinary settings
-- operations. A locked settings table must not block unrelated reconnections.
CREATE TABLE database_identity (
 singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK(singleton),
 id UUID NOT NULL
);
INSERT INTO database_identity(singleton,id)
 SELECT true,nspi_guid FROM settings WHERE singleton;

-- Keeping this coupled in the database also protects a newer process when an
-- older compatible recovery CLI rotates the address-book namespace.
CREATE FUNCTION sm_database_identity() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE database_identity SET id=NEW.nspi_guid WHERE singleton;
 RETURN NULL;
END $$;
CREATE TRIGGER sm_database_identity AFTER UPDATE OF nspi_guid ON settings
 FOR EACH ROW WHEN(OLD.nspi_guid IS DISTINCT FROM NEW.nspi_guid)
 EXECUTE FUNCTION sm_database_identity();
