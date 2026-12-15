CREATE TABLE service_secrets (
    purpose text PRIMARY KEY,
    value bytea NOT NULL
);
CREATE TABLE transport_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    sts boolean NOT NULL DEFAULT true,
    dane boolean NOT NULL DEFAULT false,
    send_reports boolean NOT NULL DEFAULT false,
    strict_tls boolean NOT NULL DEFAULT false,
    relay jsonb
);
INSERT INTO transport_policy DEFAULT VALUES;
CREATE TABLE sts_cache (
    domain text PRIMARY KEY,
    policy_id text NOT NULL,
    policy text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE TABLE sts_domains (
    domain text PRIMARY KEY REFERENCES domains(name) ON DELETE CASCADE,
    mode text NOT NULL CHECK(mode IN ('testing','enforce','none')),
    max_age integer NOT NULL CHECK(max_age BETWEEN 0 AND 31557600),
    revision text NOT NULL,
    reports boolean NOT NULL DEFAULT false
);
CREATE TABLE tls_outcomes (
    day date NOT NULL DEFAULT (now() AT TIME ZONE 'UTC')::date,
    domain text NOT NULL,
    mx text NOT NULL,
    policy_kind text NOT NULL,
    policy_lines text[] NOT NULL,
    result text NOT NULL,
    count bigint NOT NULL DEFAULT 1,
    published_at timestamptz,
    PRIMARY KEY (day,domain,mx,policy_kind,result)
);
CREATE INDEX tls_unreported ON tls_outcomes(day,domain) WHERE published_at IS NULL;
CREATE TABLE tls_received (
    domain text NOT NULL REFERENCES domains ON DELETE CASCADE,
    reporter text NOT NULL,
    report_id text NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    successes bigint NOT NULL,
    failures bigint NOT NULL,
    PRIMARY KEY(domain,reporter,report_id)
);
ALTER TABLE queue ADD COLUMN tls_report boolean NOT NULL DEFAULT false;
