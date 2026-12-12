-- Account IDs remain stable across recovery. Synchronization counters and native
-- object IDs live in a separate namespace, rotated by the offline recovery CLI.
-- NULL preserves the original namespace for databases created before recovery.
ALTER TABLE users ADD COLUMN sync_identity UUID
 CHECK(sync_identity IS NULL OR sync_identity<>'00000000-0000-0000-0000-000000000000');

-- UIDVALIDITY is a nonzero unsigned 32-bit value on the IMAP wire.
ALTER SEQUENCE mailboxes_uid_validity_seq MAXVALUE 4294967295 NO CYCLE;
ALTER TABLE mailboxes ADD CONSTRAINT mailboxes_uid_validity_wire
 CHECK(uid_validity BETWEEN 1 AND 4294967295);

-- Restored queued deliveries may already have reached recipients after the
-- backup. Hold them for an operator's explicit per-item retry after recovery.
ALTER TABLE queue ADD COLUMN recovery_hold BOOLEAN NOT NULL DEFAULT false;
