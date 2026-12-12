-- Folder and message instance IDs share one 48-bit global counter. A separate
-- counter per table would collide when a MAPI long-term ID lacks an object type.
ALTER SEQUENCE exchange_objects_id_seq MAXVALUE 281474976710655;
ALTER TABLE mailbox_messages ADD COLUMN mapi_id BIGINT NOT NULL
 DEFAULT nextval('exchange_objects_id_seq') CHECK(mapi_id>0 AND mapi_id<281474976710656);
CREATE UNIQUE INDEX mailbox_messages_mapi_id ON mailbox_messages(mapi_id);
