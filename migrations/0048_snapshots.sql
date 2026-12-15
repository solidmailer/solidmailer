CREATE TABLE snapshot_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    schedule text NOT NULL DEFAULT 'off' CHECK(schedule IN ('off','daily','weekly')),
    hour_utc integer NOT NULL DEFAULT 2 CHECK(hour_utc BETWEEN 0 AND 23),
    retention integer NOT NULL DEFAULT 7 CHECK(retention BETWEEN 1 AND 365),
    storage jsonb,
    last_slot date
);
INSERT INTO snapshot_policy DEFAULT VALUES;
CREATE TABLE snapshot_jobs (
    id uuid PRIMARY KEY,
    action text NOT NULL CHECK(action IN ('create','verify','restore')),
    snapshot uuid NOT NULL,
    owner_id uuid,
    address text,
    created_at timestamptz NOT NULL DEFAULT now(),
    started_at timestamptz,
    finished_at timestamptz,
    status text NOT NULL DEFAULT 'pending',
    message text,
    bytes bigint,
    remote text,
    verified_at timestamptz,
    pruned_at timestamptz,
    remote_pruned_at timestamptz,
    restored bigint NOT NULL DEFAULT 0
);
CREATE INDEX recent_snapshots ON snapshot_jobs(created_at DESC);
CREATE UNIQUE INDEX one_snapshot ON snapshot_jobs((1)) WHERE status IN ('pending','running');
CREATE TABLE restored_messages (
    snapshot uuid NOT NULL,
    owner_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    original uuid NOT NULL,
    PRIMARY KEY (snapshot,owner_id,original)
);
