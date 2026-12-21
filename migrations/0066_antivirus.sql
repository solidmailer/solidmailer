-- Do not activate new delivery gates on upgrades. Only onboarding opts in.
CREATE TABLE antivirus_policy (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 outbound boolean NOT NULL DEFAULT false,
 internal boolean NOT NULL DEFAULT false,
 webdav boolean NOT NULL DEFAULT false,
 quarantine boolean NOT NULL DEFAULT false,
 max_mib integer NOT NULL DEFAULT 50 CHECK (max_mib BETWEEN 1 AND 100),
 encrypted boolean NOT NULL DEFAULT true,
 dangerous boolean NOT NULL DEFAULT true,
 mismatch boolean NOT NULL DEFAULT true,
 macros boolean NOT NULL DEFAULT true,
 update_requested timestamptz,
 started timestamptz,
 finished timestamptz,
 last_blob uuid,
 scanned bigint NOT NULL DEFAULT 0,
 findings bigint NOT NULL DEFAULT 0,
 last_error text
);
INSERT INTO antivirus_policy DEFAULT VALUES;
CREATE TABLE antivirus_events (
 created_at timestamptz NOT NULL DEFAULT now(),
 source text NOT NULL,
 outcome text NOT NULL,
 reason text NOT NULL,
 reference uuid
);
CREATE INDEX antivirus_recent ON antivirus_events(created_at DESC);
ALTER TABLE quarantine ADD COLUMN antivirus_hold boolean NOT NULL DEFAULT false;
