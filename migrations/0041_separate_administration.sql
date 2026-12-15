-- This development version is for fresh installations. Older binaries cannot
-- enforce console authentication, and must not run against this generation.
DO $$ BEGIN
 IF NOT pg_try_advisory_xact_lock(6002544335790233170) THEN
  RAISE EXCEPTION 'Stop other solidMailer processes before updating the database compatibility generation'
   USING ERRCODE='55000';
 END IF;
 IF EXISTS(SELECT 1 FROM settings WHERE configured) AND NOT EXISTS(SELECT 1 FROM server_admins WHERE active) THEN
  RAISE EXCEPTION 'Independent administrators require a fresh solidMailer installation. The existing installation was not converted.';
 END IF;
END $$;

ALTER TABLE settings DROP COLUMN acme_email, DROP CONSTRAINT settings_tls_mode_check,
 ADD CONSTRAINT tls_choice CHECK(tls_mode IN ('automatic','manual','later'));
ALTER TABLE users ADD CONSTRAINT mailbox_role CHECK(role='user');
-- Actors now span both mail and administrative identities. Retain the UUID
-- of a deleted operator for audit history.
ALTER TABLE audit_log DROP CONSTRAINT audit_log_actor_id_fkey;
UPDATE database_identity SET id=gen_random_uuid() WHERE singleton;
UPDATE settings SET database_schema=6 WHERE singleton;
