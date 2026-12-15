CREATE TABLE scheduled_mail (
    id uuid PRIMARY KEY,
    owner_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    message_id uuid NOT NULL UNIQUE REFERENCES messages ON DELETE CASCADE,
    blob uuid NOT NULL,
    identity_id text NOT NULL,
    due timestamptz NOT NULL,
    retry_at timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    failure text
);
CREATE INDEX scheduled_due ON scheduled_mail(retry_at) WHERE failure IS NULL;
CREATE INDEX scheduled_owner ON scheduled_mail(owner_id,due);
CREATE TABLE templates (
    id uuid PRIMARY KEY,
    owner_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    name text NOT NULL,
    subject text NOT NULL,
    body text NOT NULL,
    html text NOT NULL,
    UNIQUE (owner_id,name)
);
