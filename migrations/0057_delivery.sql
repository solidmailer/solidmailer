-- 'local' is never eligible for the Internet SMTP transport. Retain the
-- original separately when an outbound copy has added forwarding headers.
ALTER TABLE traffic_policy ADD COLUMN recovery_days integer NOT NULL DEFAULT 14 CHECK(recovery_days BETWEEN 1 AND 90);
ALTER TABLE queue DROP CONSTRAINT queue_status_check,
    ADD CHECK (status IN ('pending','local','delivered','failed')),
    ADD COLUMN original_id uuid REFERENCES blobs(id),
    ADD COLUMN recovery_blob uuid REFERENCES blobs(id),
    ADD COLUMN recover_until timestamptz,
    ADD COLUMN expired boolean NOT NULL DEFAULT false,
    ADD COLUMN restored boolean NOT NULL DEFAULT false,
    ADD COLUMN retried uuid,
    ADD COLUMN local_addresses text[],
    ADD COLUMN junk boolean NOT NULL DEFAULT false;
CREATE INDEX queue_original ON queue(original_id) WHERE original_id IS NOT NULL;
CREATE INDEX queue_recoverable ON queue(recovery_blob) WHERE recovery_blob IS NOT NULL;
CREATE INDEX queue_retention ON queue(recover_until) WHERE recover_until IS NOT NULL;
CREATE INDEX queue_local_due ON queue(next_attempt,id) WHERE status='local' AND NOT recovery_hold;
CREATE INDEX queue_history ON queue(completed_at) WHERE status IN ('failed','delivered');
CREATE INDEX queue_automatic ON queue(owner_id,automation,created_at) WHERE automation IS NOT NULL;
CREATE INDEX queue_recent ON queue(created_at DESC,id);
CREATE INDEX queue_failed ON queue(created_at DESC,id) WHERE status='failed';
CREATE INDEX IF NOT EXISTS queue_payload_lookup ON queue(blob_id) WHERE blob_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS upload_payload_lookup ON uploads(blob_id);

-- Exact active counters, maintained by the same transaction as the job.
-- The global count includes system mail and orphaned jobs.
CREATE TABLE spool_total(singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), active bigint NOT NULL CHECK(active>=0));
INSERT INTO spool_total(active) SELECT count(*) FROM queue WHERE status='pending';
CREATE TABLE spool_counts(owner_id uuid PRIMARY KEY, active bigint NOT NULL CHECK(active>=0));
INSERT INTO spool_counts SELECT owner_id,count(*) FROM queue WHERE status='pending' AND owner_id IS NOT NULL GROUP BY owner_id;
CREATE FUNCTION sm_count_spool() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE was_active boolean:=false; is_active boolean:=false;
BEGIN
    IF TG_OP<>'INSERT' THEN was_active:=OLD.status IN ('pending','local'); END IF;
    IF TG_OP<>'DELETE' THEN is_active:=NEW.status IN ('pending','local'); END IF;
    IF was_active<>is_active THEN
        UPDATE spool_total SET active=active+CASE WHEN is_active THEN 1 ELSE -1 END;
    ELSIF NOT is_active OR NEW.owner_id IS NOT DISTINCT FROM OLD.owner_id THEN
        RETURN NULL;
    END IF;
    IF was_active AND OLD.owner_id IS NOT NULL THEN
        UPDATE spool_counts SET active=active-1 WHERE owner_id=OLD.owner_id;
    END IF;
    IF is_active AND NEW.owner_id IS NOT NULL THEN
        INSERT INTO spool_counts VALUES(NEW.owner_id,1)
        ON CONFLICT(owner_id) DO UPDATE SET active=spool_counts.active+1;
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER spool_count AFTER INSERT OR UPDATE OF status,owner_id OR DELETE ON queue FOR EACH ROW EXECUTE FUNCTION sm_count_spool();

CREATE FUNCTION sm_retain_failure() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.status='failed' AND OLD.status IN ('pending','local') AND NEW.owner_id IS NOT NULL THEN
        NEW.recovery_blob:=COALESCE(OLD.blob_id,OLD.recovery_blob);
        NEW.recover_until:=now()+make_interval(days=>(SELECT recovery_days FROM traffic_policy));
    ELSIF NEW.status IN ('delivered','failed') THEN
        NEW.original_id:=NULL;
        NEW.recovery_blob:=NULL;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER spool_retention BEFORE UPDATE OF status ON queue FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status) EXECUTE FUNCTION sm_retain_failure();

-- Track changed references instead of rescanning every live mailbox on a timer.
CREATE INDEX IF NOT EXISTS message_payload_lookup ON messages(blob_id);
CREATE INDEX forward_return_lookup ON queue(envelope_from) WHERE automation='forward';
CREATE TABLE blob_candidates(id uuid PRIMARY KEY REFERENCES blobs(id) ON DELETE CASCADE);
INSERT INTO blob_candidates SELECT id FROM blobs;
CREATE FUNCTION sm_check_blob() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_TABLE_NAME='blobs' THEN
        INSERT INTO blob_candidates VALUES(NEW.id);
    ELSE
        IF OLD.blob_id IS NOT NULL AND (TG_OP='DELETE' OR NEW.blob_id IS DISTINCT FROM OLD.blob_id) THEN
            INSERT INTO blob_candidates VALUES(OLD.blob_id) ON CONFLICT(id) DO UPDATE SET id=excluded.id;
        END IF;
        IF TG_TABLE_NAME='queue' THEN
            IF OLD.original_id IS NOT NULL AND (TG_OP='DELETE' OR NEW.original_id IS DISTINCT FROM OLD.original_id) THEN
                INSERT INTO blob_candidates VALUES(OLD.original_id) ON CONFLICT(id) DO UPDATE SET id=excluded.id;
            END IF;
            IF OLD.recovery_blob IS NOT NULL AND (TG_OP='DELETE' OR NEW.recovery_blob IS DISTINCT FROM OLD.recovery_blob) THEN
                INSERT INTO blob_candidates VALUES(OLD.recovery_blob) ON CONFLICT(id) DO UPDATE SET id=excluded.id;
            END IF;
        END IF;
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER new_blob AFTER INSERT ON blobs FOR EACH ROW EXECUTE FUNCTION sm_check_blob();
CREATE TRIGGER released_mail AFTER DELETE OR UPDATE OF blob_id ON messages FOR EACH ROW EXECUTE FUNCTION sm_check_blob();
CREATE TRIGGER released_upload AFTER DELETE OR UPDATE OF blob_id ON uploads FOR EACH ROW EXECUTE FUNCTION sm_check_blob();
CREATE TRIGGER released_job AFTER DELETE OR UPDATE OF blob_id,original_id,recovery_blob ON queue FOR EACH ROW EXECUTE FUNCTION sm_check_blob();
CREATE VIEW reclaimable_blobs AS SELECT b.id,octet_length(b.raw) AS bytes FROM blobs b JOIN blob_candidates c ON b.id=c.id
   WHERE NOT EXISTS(SELECT FROM messages m WHERE m.blob_id=b.id)
     AND NOT EXISTS(SELECT FROM uploads u WHERE u.blob_id=b.id)
     AND NOT EXISTS(SELECT FROM queue q WHERE q.blob_id=b.id)
     AND NOT EXISTS(SELECT FROM queue q WHERE q.original_id=b.id)
     AND NOT EXISTS(SELECT FROM queue q WHERE q.recovery_blob=b.id);
CREATE INDEX submission_history ON submissions(created_at);
