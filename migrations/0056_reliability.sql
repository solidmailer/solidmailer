-- Destination order is independent of queue history retention.
CREATE TABLE delivery_turns (
    domain text PRIMARY KEY,
    started_at timestamptz NOT NULL
);
CREATE INDEX queue_due_destination ON queue (lower(split_part(recipient,'@',2)),next_attempt,id)
    WHERE status='pending' AND NOT recovery_hold;

-- The acknowledgement and delivery writes commit in the same transaction.
CREATE TABLE api_sends (
    id uuid PRIMARY KEY,
    owner_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    key_id uuid NOT NULL,
    request_key bytea,
    payload_hash bytea NOT NULL,
    result jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE(owner_id,key_id,request_key)
);
CREATE INDEX api_sends_created ON api_sends(created_at);
CREATE TABLE api_send_recipients (
    send_id uuid NOT NULL REFERENCES api_sends ON DELETE CASCADE,
    recipient text NOT NULL,
    job uuid UNIQUE,
    state text NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (send_id,recipient)
);

CREATE TABLE mail_webhook (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    events text[] NOT NULL DEFAULT '{}',
    revision uuid NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO mail_webhook DEFAULT VALUES;
CREATE TABLE mail_webhook_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    revision uuid NOT NULL,
    event text NOT NULL,
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    due timestamptz DEFAULT now()
);
CREATE INDEX mail_webhook_due ON mail_webhook_jobs(due) WHERE due IS NOT NULL;
CREATE INDEX mail_webhook_age ON mail_webhook_jobs(created_at);
-- Only envelope metadata is exported. A local delivery can produce both an
-- incoming event and a delivered event. Retried jobs keep their event UUID.
CREATE FUNCTION sm_mail_event_changes() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE kind text; target uuid;
BEGIN
    IF NEW.direction='outgoing' AND NEW.job IS NOT NULL
        AND NEW.status IN ('delivered','deferred','failed') THEN
        UPDATE api_send_recipients SET state=CASE WHEN NEW.status='failed' THEN 'bounced' ELSE NEW.status END,
          updated_at=clock_timestamp(),attempts=NEW.attempt WHERE job=NEW.job;
    END IF;
    IF NEW.status IN ('accepted','junk','released') THEN
        kind:='incoming';
    ELSIF NEW.direction='outgoing' AND NEW.status IN ('delivered','deferred','failed') AND NEW.job IS NOT NULL THEN
        kind:=CASE WHEN NEW.status='failed' THEN 'bounced' ELSE NEW.status END;
    ELSE
        RETURN NEW;
    END IF;
    SELECT w.revision INTO target FROM mail_webhook w,api_access a
        WHERE a.enabled AND cardinality(w.events)>0;
    IF target IS NOT NULL THEN
        INSERT INTO mail_webhook_jobs(revision,event,payload)
        SELECT target,k,jsonb_build_object('trace_id',NEW.trace_id,'message_id',NEW.message_ref,
          'sender',NEW.sender,'recipient',NEW.recipient,'time',NEW.happened_at,'attempt',NEW.attempt)
        FROM mail_webhook w,unnest(CASE WHEN kind='incoming' AND NEW.direction='outgoing'
          THEN ARRAY['incoming','delivered'] ELSE ARRAY[kind] END) k
        WHERE w.revision=target AND k=ANY(w.events);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER mail_event_changes AFTER INSERT ON mail_events
    FOR EACH ROW EXECUTE FUNCTION sm_mail_event_changes();

CREATE INDEX queue_trace_lookup ON queue(trace_id) WHERE automation IS NULL;
ALTER TABLE traffic_policy ADD COLUMN storage_warning_percent integer NOT NULL DEFAULT 90
    CHECK (storage_warning_percent BETWEEN 1 AND 100);
