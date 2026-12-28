-- Additive and inactive until an administrator sets a scoped rule.
ALTER TABLE screening
 ADD COLUMN disabled_groups text[] NOT NULL DEFAULT '{}',
 ADD COLUMN trusted_ips text[] NOT NULL DEFAULT '{}',
 ADD COLUMN denied_ips text[] NOT NULL DEFAULT '{}',
 ADD COLUMN lock_scores boolean NOT NULL DEFAULT false;
ALTER TABLE antivirus_policy
 ADD COLUMN extensions text[] NOT NULL DEFAULT '{}',
 ADD COLUMN mime_types text[] NOT NULL DEFAULT '{}',
 ADD COLUMN active_pdf boolean NOT NULL DEFAULT false,
 ADD COLUMN scan_seconds integer NOT NULL DEFAULT 25 CHECK (scan_seconds BETWEEN 5 AND 90),
 ADD COLUMN concurrency integer NOT NULL DEFAULT 3 CHECK (concurrency BETWEEN 1 AND 6),
 ADD COLUMN warn_hours integer NOT NULL DEFAULT 72 CHECK (warn_hours BETWEEN 12 AND 168);
CREATE TABLE protection_rules (
 domain text UNIQUE REFERENCES domains(name) ON DELETE CASCADE,
 owner_id uuid UNIQUE REFERENCES users(id) ON DELETE CASCADE,
 rules jsonb NOT NULL,
 CHECK (num_nonnulls(domain,owner_id)=1)
);
CREATE INDEX av_reference ON antivirus_events(reference);
