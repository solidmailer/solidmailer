CREATE TABLE exchange_devices (
 owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 device_id TEXT NOT NULL CHECK(octet_length(device_id) BETWEEN 1 AND 64),
 device_type TEXT NOT NULL CHECK(octet_length(device_type) BETWEEN 1 AND 64),
 credential_id UUID REFERENCES app_passwords(id) ON DELETE CASCADE,
 policy_key BIGINT NOT NULL DEFAULT 1 CHECK(policy_key BETWEEN 1 AND 4294967295),
 provisioned BOOLEAN NOT NULL DEFAULT false,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(owner_id,device_id)
);
CREATE TABLE exchange_client_requests (
 owner_id UUID NOT NULL,
 device_id TEXT NOT NULL,
 request_id TEXT NOT NULL CHECK(octet_length(request_id) BETWEEN 1 AND 256),
 command TEXT NOT NULL,
 digest TEXT NOT NULL CHECK(length(digest)=64),
 response BYTEA NOT NULL CHECK(octet_length(response)<=65536),
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(owner_id,device_id,command,request_id),
 FOREIGN KEY(owner_id,device_id) REFERENCES exchange_devices(owner_id,device_id) ON DELETE CASCADE
);
CREATE INDEX exchange_client_requests_expiration ON exchange_client_requests(created_at);
