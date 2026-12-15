CREATE TABLE operations (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    provider text NOT NULL DEFAULT 'off' CHECK(provider IN ('off','webhook','discord','slack','ntfy')),
    heartbeat boolean NOT NULL DEFAULT false,
    heartbeat_at timestamptz,
    heartbeat_ok boolean,
    email boolean NOT NULL DEFAULT true,
    categories text[] NOT NULL DEFAULT ARRAY['storage','delivery','certificates','backup','services','updates'],
    analyzed_at timestamptz
);
INSERT INTO operations DEFAULT VALUES;
CREATE TABLE notifications (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now(),
    category text NOT NULL,
    title text NOT NULL,
    body text NOT NULL,
    seen_at timestamptz,
    external_status text NOT NULL DEFAULT 'off',
    attempts smallint NOT NULL DEFAULT 0,
    next_attempt timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX recent_notifications ON notifications(created_at DESC);
