-- A mailbox cursor must not scan unrelated accounts' global membership IDs
-- or repeatedly sort every message in a folder when fetching a small page.
CREATE INDEX mailbox_messages_mapi_cursor
    ON mailbox_messages(owner_id,mailbox_id,mapi_id);
