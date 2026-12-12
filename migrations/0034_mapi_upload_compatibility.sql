-- Generation 2 readers synthesize native-only change history. They cannot
-- safely serve or edit a database containing imported foreign predecessors.
-- Refuse the boundary while another application holds its shared lease.
DO $$ BEGIN
 IF NOT pg_try_advisory_xact_lock(6002544335790233170) THEN
  RAISE EXCEPTION 'Stop other solidMailer processes before updating the database compatibility generation'
   USING ERRCODE='55000';
 END IF;
END $$;

-- Backend loss can remove old leases without terminating their processes.
-- Their reconnect guard must refuse the newly migrated database as well.
UPDATE database_identity SET id=gen_random_uuid() WHERE singleton;
UPDATE settings SET database_schema=3 WHERE singleton;
