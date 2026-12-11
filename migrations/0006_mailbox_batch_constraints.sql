ALTER TABLE mailboxes DROP CONSTRAINT mailboxes_owner_id_name_key;
ALTER TABLE mailboxes ADD CONSTRAINT mailboxes_owner_name UNIQUE(owner_id,name) DEFERRABLE INITIALLY IMMEDIATE;
DROP INDEX mailbox_role_unique;
ALTER TABLE mailboxes ADD CONSTRAINT mailboxes_owner_role UNIQUE(owner_id,role) DEFERRABLE INITIALLY IMMEDIATE;
