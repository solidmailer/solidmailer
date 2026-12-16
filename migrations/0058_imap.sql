-- IMAP mod-sequences have a separate lifetime from the compacted JMAP journal.
-- Mailbox writes already serialize on the account row.
CREATE SEQUENCE imap_revision START WITH 2;
ALTER TABLE mailbox_messages ADD COLUMN imap_rev bigint NOT NULL DEFAULT 1;
ALTER TABLE mailboxes ADD COLUMN imap_floor bigint NOT NULL DEFAULT 1;
CREATE INDEX imap_changes ON mailbox_messages(mailbox_id,imap_rev);
CREATE TABLE imap_removed(
  mailbox_id uuid REFERENCES mailboxes(id) ON DELETE CASCADE,
  uid bigint NOT NULL, revision bigint NOT NULL,
  removed_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(mailbox_id,uid)
);
CREATE INDEX imap_deletions ON imap_removed(mailbox_id,revision);
CREATE INDEX imap_removed_at ON imap_removed(removed_at);
CREATE FUNCTION sm_imap_revision() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='DELETE' THEN
        INSERT INTO imap_removed(mailbox_id,uid,revision)
        SELECT OLD.mailbox_id,OLD.uid,nextval('imap_revision') WHERE EXISTS(SELECT FROM mailboxes WHERE id=OLD.mailbox_id);
        RETURN OLD;
    END IF;
    IF TG_OP='INSERT' OR OLD.flags IS DISTINCT FROM NEW.flags THEN
        NEW.imap_rev:=nextval('imap_revision');
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER imap_revision BEFORE INSERT OR DELETE OR UPDATE OF flags ON mailbox_messages
    FOR EACH ROW EXECUTE FUNCTION sm_imap_revision();
CREATE VIEW imap_state AS SELECT id,owner_id,uid_next,imap_floor,
    greatest(imap_floor,
        (SELECT max(imap_rev) FROM mailbox_messages WHERE mailbox_id=m.id),
        (SELECT max(revision) FROM imap_removed WHERE mailbox_id=m.id)) AS highest
    FROM mailboxes m;
-- A portable candidate index for substring matching. Unindexed and large
-- messages always pass through to the exact MIME matcher.
ALTER TABLE blob_mail_index ADD COLUMN imap_grams smallint[];
CREATE INDEX imap_grams ON blob_mail_index USING gin(imap_grams);
CREATE INDEX imap_unindexed ON blob_mail_index(blob_id) WHERE version<6;
