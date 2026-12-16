ALTER TABLE users ADD COLUMN share_busy boolean NOT NULL DEFAULT false;
ALTER TABLE queue ADD COLUMN schedule_trusted boolean NOT NULL DEFAULT false;
-- Replies are ordered by event revision and DTSTAMP. Retain tombstones for
-- cancelled invitations so a delayed REQUEST cannot revive the event.
CREATE TABLE calendar_revisions(
    owner_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    uid text NOT NULL,
    instance text NOT NULL,
    sender text NOT NULL,
    revision bigint NOT NULL,
    stamp timestamptz NOT NULL,
    action text NOT NULL,
    changed timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(owner_id,uid,instance,sender)
);
CREATE INDEX calendar_revision_age ON calendar_revisions(changed);
CREATE INDEX calendar_resource_lookup ON dav_nodes(owner_id,resource_uid) WHERE resource_uid IS NOT NULL;
