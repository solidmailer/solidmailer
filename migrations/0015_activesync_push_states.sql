ALTER TABLE exchange_devices ADD COLUMN folder_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE exchange_devices ADD COLUMN ping_interval INTEGER NOT NULL DEFAULT 60 CHECK(ping_interval BETWEEN 1 AND 300);
ALTER TABLE exchange_devices ADD COLUMN ping_folders JSONB NOT NULL DEFAULT '[]' CHECK(octet_length(ping_folders::text)<=16384);
CREATE TABLE exchange_device_collections (
 owner_id UUID NOT NULL,
 device_id TEXT NOT NULL,
 collection_id UUID NOT NULL,
 change_seq BIGINT NOT NULL DEFAULT 0,
 initial BOOLEAN NOT NULL DEFAULT true,
 seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(owner_id,device_id,collection_id),
 FOREIGN KEY(owner_id,device_id) REFERENCES exchange_devices(owner_id,device_id) ON DELETE CASCADE
);
