CREATE TABLE exchange_objects (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (id>0 AND id<281474976710656),
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    source_id UUID NOT NULL,
    public_id UUID NOT NULL,
    properties JSONB NOT NULL DEFAULT '{}',
    change_seq BIGINT NOT NULL DEFAULT 0,
    deleted BOOLEAN NOT NULL DEFAULT false,
    UNIQUE(owner_id,kind,source_id),
    UNIQUE(owner_id,kind,public_id),
    CHECK (octet_length(properties::text)<=65536)
);
CREATE INDEX exchange_objects_owner ON exchange_objects(owner_id,id);
