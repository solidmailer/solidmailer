CREATE TABLE screening (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    dmarc text NOT NULL DEFAULT 'enforce' CHECK(dmarc IN ('monitor','enforce')),
    reject_spf boolean NOT NULL DEFAULT false,
    reject_dkim boolean NOT NULL DEFAULT false,
    rspamd boolean NOT NULL DEFAULT false,
    rspamd_port integer NOT NULL DEFAULT 11333 CHECK(rspamd_port BETWEEN 1024 AND 65535),
    antivirus boolean NOT NULL DEFAULT false,
    defer_on_error boolean NOT NULL DEFAULT true,
    junk_score real NOT NULL DEFAULT 6,
    hold_score real NOT NULL DEFAULT 12,
    reject_score real NOT NULL DEFAULT 20,
    retention_days integer NOT NULL DEFAULT 14 CHECK(retention_days BETWEEN 1 AND 90),
    allow_list text[] NOT NULL DEFAULT '{}',
    block_list text[] NOT NULL DEFAULT '{}',
    CHECK(junk_score > 0 AND junk_score <= hold_score AND hold_score <= reject_score AND reject_score <= 1000)
);
INSERT INTO screening DEFAULT VALUES;
CREATE TABLE spam_preferences (
    owner_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE,
    allow_list text[] NOT NULL DEFAULT '{}',
    block_list text[] NOT NULL DEFAULT '{}',
    junk_score real CHECK(junk_score BETWEEN 1 AND 1000)
);
CREATE TABLE quarantine (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now(),
    recipients text[] NOT NULL,
    routing jsonb NOT NULL,
    sender text NOT NULL,
    subject text NOT NULL,
    message_ref text NOT NULL,
    reason text NOT NULL,
    score real NOT NULL,
    size bigint NOT NULL,
    raw bytea NOT NULL
);
CREATE INDEX quarantine_time ON quarantine(created_at);
CREATE TABLE spam_reports (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now(),
    owner_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    message uuid NOT NULL,
    sender text NOT NULL,
    spam boolean NOT NULL,
    UNIQUE (owner_id,message)
);
CREATE INDEX spam_reports_history ON spam_reports(owner_id,sender,created_at DESC);
