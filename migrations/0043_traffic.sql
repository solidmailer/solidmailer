-- Fixed UTC windows. Counters and message writes commit together.
CREATE TABLE send_limits (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_id uuid UNIQUE REFERENCES users ON DELETE CASCADE,
    domain text UNIQUE REFERENCES domains ON DELETE CASCADE,
    hourly integer NOT NULL CHECK(hourly BETWEEN 0 AND 10000000),
    daily integer NOT NULL CHECK(daily BETWEEN 0 AND 100000000),
    hour_start timestamptz NOT NULL DEFAULT '-infinity',
    day_start timestamptz NOT NULL DEFAULT '-infinity',
    hour_used bigint NOT NULL DEFAULT 0,
    day_used bigint NOT NULL DEFAULT 0,
    CHECK(num_nonnulls(owner_id,domain)=1)
);

CREATE TABLE traffic_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    retry_minutes integer NOT NULL DEFAULT 30 CHECK(retry_minutes BETWEEN 1 AND 1440),
    max_retry_minutes integer NOT NULL DEFAULT 360 CHECK(max_retry_minutes BETWEEN retry_minutes AND 1440),
    expire_hours integer NOT NULL DEFAULT 120 CHECK(expire_hours BETWEEN 1 AND 720),
    tracking_days integer NOT NULL DEFAULT 30 CHECK(tracking_days BETWEEN 1 AND 365),
    reserve_mib integer NOT NULL DEFAULT 256 CHECK(reserve_mib BETWEEN 0 AND 1048576)
);
INSERT INTO traffic_policy DEFAULT VALUES;

-- Each row describes one envelope recipient and one result. No subject or body.
CREATE TABLE mail_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    happened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    trace_id uuid NOT NULL,
    job uuid,
    message_ref text NOT NULL,
    sender text NOT NULL,
    recipient text NOT NULL,
    direction text NOT NULL CHECK (direction IN ('incoming','outgoing')),
    status text NOT NULL CHECK(status IN ('accepted','queued','delivered','failed','rejected',
        'deferred','quarantined','junk','released','reported','discarded')),
    detail text NOT NULL DEFAULT '',
    attempt integer NOT NULL DEFAULT 0
);
CREATE INDEX mail_events_time ON mail_events(happened_at DESC);
CREATE INDEX mail_events_trace ON mail_events(trace_id,id);
CREATE INDEX mail_events_job ON mail_events(job) WHERE job IS NOT NULL;
CREATE INDEX mail_events_sender ON mail_events(lower(sender),id);
CREATE INDEX mail_events_recipient ON mail_events(lower(recipient),id);
CREATE INDEX mail_events_message ON mail_events(message_ref,id);
CREATE INDEX audit_log_time ON audit_log(created_at DESC);

ALTER TABLE queue ADD COLUMN trace_id uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN message_ref text NOT NULL DEFAULT '';
CREATE FUNCTION sm_queue_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE result text;
BEGIN
    IF TG_OP='INSERT' THEN
        result:='queued';
    ELSIF NEW.status<>OLD.status AND NEW.status IN ('delivered','failed') THEN
        result:=NEW.status;
    ELSIF NEW.status='pending' AND NEW.lease_token IS NULL AND OLD.lease_token IS NOT NULL AND NEW.last_error IS NOT NULL THEN
        result:='deferred';
    ELSE
        RETURN NEW;
    END IF;
    INSERT INTO mail_events(trace_id,job,message_ref,sender,recipient,direction,status,detail,attempt)
        VALUES(NEW.trace_id,NEW.id,left(NEW.message_ref,512),NEW.envelope_from,NEW.recipient,
            'outgoing',result,left(COALESCE(NEW.last_error,NEW.automation,''),512),NEW.attempts);
    RETURN NEW;
END $$;
CREATE TRIGGER queue_event AFTER INSERT OR UPDATE OF status,lease_token ON queue
    FOR EACH ROW EXECUTE FUNCTION sm_queue_event();
