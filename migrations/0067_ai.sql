-- Settings never contain credentials. An empty policy uses the disabled defaults.
CREATE TABLE ai_policy(
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    settings jsonb NOT NULL DEFAULT '{}'
);
INSERT INTO ai_policy DEFAULT VALUES;

-- Reuse the delivery verdict as a durable, at-most-once work item. Neither
-- pre-upgrade mail nor mail received with checks off can enter the queue.
ALTER TABLE junk_verdicts ADD COLUMN ai_revision uuid, ADD COLUMN ai_queued timestamptz, ADD COLUMN ai_running timestamptz;
CREATE INDEX ai_waiting ON junk_verdicts(ai_queued) WHERE ai_revision IS NOT NULL;
CREATE TABLE ai_opt_out(owner_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE);
CREATE TABLE ai_risk(
    message uuid PRIMARY KEY REFERENCES messages ON DELETE CASCADE,
    assessment jsonb NOT NULL,
    checked_at timestamptz NOT NULL DEFAULT now()
);

-- Aggregate counters only. No prompts, message IDs, answers or provider errors.
CREATE TABLE ai_usage(
    month date NOT NULL,
    task text NOT NULL,
    provider text NOT NULL,
    requests bigint NOT NULL DEFAULT 0,
    completed bigint NOT NULL DEFAULT 0,
    tokens bigint NOT NULL DEFAULT 0,
    cost bigint NOT NULL DEFAULT 0,
    PRIMARY KEY(month,task,provider)
);
CREATE TABLE ai_daily(
    owner_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE,
    day date NOT NULL,
    requests bigint NOT NULL
);
