-- The allocator uses distinct validity values across mailbox instances. Enforce
-- that invariant when an offline recovery replaces an entire set of values.
ALTER TABLE mailboxes ADD CONSTRAINT mailboxes_uid_validity_unique UNIQUE(uid_validity);
