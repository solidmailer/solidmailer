CREATE TABLE diagnostic_plans (
 domain text PRIMARY KEY REFERENCES domains(name) ON DELETE CASCADE,
 operator_id uuid REFERENCES server_admins(id) ON DELETE SET NULL,
 target text NOT NULL DEFAULT '', zone text NOT NULL DEFAULT '',
 monitor boolean NOT NULL DEFAULT false, due timestamptz NOT NULL DEFAULT now(),
 revision uuid NOT NULL DEFAULT gen_random_uuid()
);
CREATE TABLE diagnostic_runs (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 domain text NOT NULL REFERENCES domains(name) ON DELETE CASCADE,
 created_at timestamptz NOT NULL DEFAULT now(), checks jsonb NOT NULL
);
CREATE INDEX diagnostic_recent ON diagnostic_runs(domain,id DESC);
