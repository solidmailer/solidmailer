-- Outbound policy is independent of inbound quarantine and local mailbox access.
CREATE TABLE delivery_guard (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 scan boolean NOT NULL DEFAULT true,
 score real NOT NULL DEFAULT 12 CHECK (score BETWEEN 1 AND 1000),
 burst integer NOT NULL DEFAULT 60 CHECK(burst BETWEEN 0 AND 1000000),
 hourly integer NOT NULL DEFAULT 500 CHECK(hourly BETWEEN 0 AND 10000000),
 failures integer NOT NULL DEFAULT 50 CHECK(failures BETWEEN 0 AND 100),
 minimum integer NOT NULL DEFAULT 20 CHECK(minimum BETWEEN 2 AND 100000),
 learning boolean NOT NULL DEFAULT true
);
INSERT INTO delivery_guard DEFAULT VALUES;
CREATE TABLE sender_guard (
 owner_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE,
 minute_at timestamptz NOT NULL DEFAULT now(),
 minute_used bigint NOT NULL DEFAULT 0,
 hour_at timestamptz NOT NULL DEFAULT now(),
 hour_used bigint NOT NULL DEFAULT 0,
 results_at timestamptz NOT NULL DEFAULT now(),
 sent bigint NOT NULL DEFAULT 0, rejected bigint NOT NULL DEFAULT 0,
 paused_at timestamptz, reason text,
 alert_pending boolean NOT NULL DEFAULT false
);
ALTER TABLE queue ADD COLUMN outbound_review text CHECK(outbound_review IN ('flagged','approved','cancel'));
CREATE INDEX queue_sender_pending ON queue(owner_id,created_at) WHERE status='pending' AND automation IS NULL;
CREATE INDEX sender_guard_paused ON sender_guard(paused_at) WHERE paused_at IS NOT NULL;
