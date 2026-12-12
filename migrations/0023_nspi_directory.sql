-- Directory IDs survive reconnects and backup/restore. They are never reused
-- after an account is removed; values below 0x10 are NSPI positioning signals.
CREATE SEQUENCE nspi_directory_id_seq AS BIGINT MINVALUE 256 MAXVALUE 4294967295 NO CYCLE;
ALTER TABLE users ADD COLUMN nspi_id BIGINT NOT NULL DEFAULT nextval('nspi_directory_id_seq')
 CONSTRAINT sm_nspi_id_range CHECK(nspi_id BETWEEN 256 AND 4294967295);
CREATE UNIQUE INDEX users_nspi_id ON users(nspi_id);
CREATE INDEX users_nspi_order ON users(lower(display_name) COLLATE "C",email COLLATE "C",nspi_id);
ALTER TABLE settings ADD COLUMN nspi_guid UUID NOT NULL DEFAULT gen_random_uuid();
