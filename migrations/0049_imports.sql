CREATE TABLE imports (
    id uuid PRIMARY KEY,
    owner_id uuid REFERENCES users ON DELETE CASCADE,
    kind text NOT NULL,
    label text NOT NULL,
    fingerprint text NOT NULL,
    status text NOT NULL DEFAULT 'running',
    checkpoint bigint NOT NULL DEFAULT 0,
    processed bigint NOT NULL DEFAULT 0,
    started_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX recent_imports ON imports(updated_at DESC);
