-- Expiry starts at folder entry. Existing folders get the full grace period.
ALTER TABLE mailbox_messages ADD COLUMN entered_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX mailbox_age ON mailbox_messages(mailbox_id,entered_at);
CREATE TABLE retention (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 trash_days integer NOT NULL DEFAULT 30 CHECK(trash_days BETWEEN 0 AND 3650),
 junk_days integer NOT NULL DEFAULT 30 CHECK(junk_days BETWEEN 0 AND 3650),
 recover_days integer NOT NULL DEFAULT 14 CHECK(recover_days BETWEEN 0 AND 365),
 limit_mib integer NOT NULL DEFAULT 256 CHECK(limit_mib BETWEEN 0 AND 1048576)
);
INSERT INTO retention DEFAULT VALUES;
CREATE TABLE deleted_mail (
 id uuid PRIMARY KEY, owner_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 blob_id uuid NOT NULL REFERENCES blobs(id), subject text NOT NULL, sender text NOT NULL,
 size bigint NOT NULL, received_at timestamptz NOT NULL, deleted_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL
);
CREATE INDEX deleted_owner ON deleted_mail(owner_id,deleted_at DESC,id);
CREATE INDEX deleted_expiry ON deleted_mail(expires_at);
CREATE INDEX deleted_blob ON deleted_mail(blob_id);
CREATE TRIGGER released_deleted AFTER DELETE ON deleted_mail FOR EACH ROW EXECUTE FUNCTION sm_check_blob();
CREATE OR REPLACE VIEW reclaimable_blobs AS SELECT b.id,octet_length(b.raw) AS bytes FROM blobs b JOIN blob_candidates c ON b.id=c.id
   WHERE NOT EXISTS(SELECT FROM messages m WHERE m.blob_id=b.id)
     AND NOT EXISTS(SELECT FROM uploads u WHERE u.blob_id=b.id)
     AND NOT EXISTS(SELECT FROM queue q WHERE q.blob_id=b.id)
     AND NOT EXISTS(SELECT FROM queue q WHERE q.original_id=b.id)
     AND NOT EXISTS(SELECT FROM queue q WHERE q.recovery_blob=b.id)
     AND NOT EXISTS(SELECT FROM deleted_mail m WHERE m.blob_id=b.id);

-- Track bytes so deleting one message does not rescan the entire recovery store.
CREATE TABLE deleted_usage(owner_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE,
 bytes bigint NOT NULL CHECK(bytes>=0));
CREATE FUNCTION sm_deleted_release() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE deleted_usage s SET bytes=s.bytes-d.total
 FROM (SELECT owner_id,sum(size)::bigint total FROM released GROUP BY owner_id) d
 WHERE s.owner_id=d.owner_id;
 RETURN NULL;
END $$;
CREATE TRIGGER deleted_release AFTER DELETE ON deleted_mail REFERENCING OLD TABLE AS released
FOR EACH STATEMENT EXECUTE FUNCTION sm_deleted_release();

CREATE FUNCTION sm_trim_deleted(account uuid, budget bigint) RETURNS void LANGUAGE sql AS $$
 DELETE FROM deleted_mail WHERE id IN (
    SELECT id FROM (SELECT id,sum(size) OVER (ORDER BY deleted_at DESC,id) used
                    FROM deleted_mail WHERE owner_id=account) t WHERE used>budget
 )
$$;
-- Process one set per DELETE, irrespective of how many messages were expunged.
CREATE FUNCTION sm_save_deleted() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE p retention; account uuid; amount bigint; stamp timestamptz:=clock_timestamp();
BEGIN
 SELECT * INTO p FROM retention;
 IF p.recover_days>0 AND p.limit_mib>0 THEN
   INSERT INTO deleted_mail
     SELECT m.id,m.owner_id,m.blob_id,left(m.subject,500),left(m.from_address,500),
            m.size,m.received_at,stamp,stamp+make_interval(days=>p.recover_days)
     FROM removed m JOIN users u ON u.id=m.owner_id WHERE m.size<=p.limit_mib::bigint*1048576;
   FOR account,amount IN
     SELECT m.owner_id,sum(m.size)::bigint FROM removed m JOIN users u ON u.id=m.owner_id
     WHERE m.size<=p.limit_mib::bigint*1048576 GROUP BY m.owner_id ORDER BY m.owner_id
   LOOP
     INSERT INTO deleted_usage VALUES(account,amount)
       ON CONFLICT(owner_id) DO UPDATE SET bytes=deleted_usage.bytes+EXCLUDED.bytes
       RETURNING bytes INTO amount;
     IF amount>p.limit_mib::bigint*1048576 THEN
        PERFORM sm_trim_deleted(account,p.limit_mib::bigint*1048576);
     END IF;
   END LOOP;
 END IF;
 RETURN NULL;
END $$;
CREATE TRIGGER retain_deleted AFTER DELETE ON messages REFERENCING OLD TABLE AS removed
FOR EACH STATEMENT EXECUTE FUNCTION sm_save_deleted();

ALTER TABLE queue ADD COLUMN transactional boolean NOT NULL DEFAULT false;
CREATE TABLE destination_pacing(
 domain text PRIMARY KEY, per_minute integer NOT NULL DEFAULT 0 CHECK(per_minute BETWEEN 0 AND 60000),
 next_slot timestamptz, paused_until timestamptz, strikes integer NOT NULL DEFAULT 0
);
CREATE TABLE sender_routes(
 domain text PRIMARY KEY, transactional boolean NOT NULL DEFAULT false,
 relays jsonb NOT NULL, secrets bytea[] NOT NULL
);
CREATE TABLE teams(owner_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE);
CREATE TABLE team_members(
 owner_id uuid REFERENCES teams ON DELETE CASCADE,
 member_id uuid REFERENCES users ON DELETE CASCADE,
 rights text NOT NULL, PRIMARY KEY(owner_id,member_id), CHECK(owner_id<>member_id)
);
CREATE INDEX memberships_by_member ON team_members(member_id);
CREATE TABLE domain_automation(
 domain text PRIMARY KEY REFERENCES domains(name) ON DELETE CASCADE,
 certificate text NOT NULL DEFAULT 'off' CHECK(certificate IN ('off','services','wildcard')),
 rotation_days integer NOT NULL DEFAULT 0 CHECK(rotation_days=0 OR rotation_days BETWEEN 30 AND 730),
 monitor boolean NOT NULL DEFAULT false, rotated_at timestamptz NOT NULL DEFAULT now(),
 checked_at timestamptz, snapshot jsonb, problem text, next_run timestamptz NOT NULL DEFAULT now()
);
CREATE FUNCTION sm_assign_priority() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF NEW.status='pending' THEN
  NEW.transactional:=NEW.transactional OR coalesce((SELECT transactional FROM sender_routes
   WHERE domain IN (lower(split_part(NEW.envelope_from,'@',2)),'*') ORDER BY domain='*' LIMIT 1),false);
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER mail_priority BEFORE INSERT ON queue FOR EACH ROW EXECUTE FUNCTION sm_assign_priority();

ALTER TABLE domain_automation ADD COLUMN operator_id uuid REFERENCES server_admins ON DELETE SET NULL,
 ADD COLUMN revision uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE host_certificates ADD COLUMN automated boolean NOT NULL DEFAULT false;
CREATE OR REPLACE VIEW browser_names AS
 SELECT webmail_hostname AS hostname FROM settings WHERE webmail_hostname<>''
 UNION SELECT admin_hostname FROM settings WHERE admin_hostname<>''
 UNION SELECT w.hostname FROM webmail_hosts w LEFT JOIN domains d ON w.domain=d.name WHERE w.domain IS NULL OR d.active
 UNION SELECT 'mta-sts.'||s.domain FROM sts_domains s JOIN domains d ON d.name=s.domain WHERE d.active
 UNION SELECT 'autoconfig.'||name FROM domains WHERE active
 UNION SELECT 'ua-auto-config.'||name FROM domains WHERE active
 UNION SELECT '*.'||a.domain FROM domain_automation a JOIN domains d ON d.name=a.domain WHERE d.active AND a.certificate='wildcard';
CREATE VIEW automated_names AS
 SELECT DISTINCT n.hostname FROM browser_names n JOIN domain_automation a ON right(n.hostname,length(a.domain)+1)='.'||a.domain
 JOIN domains d ON d.name=a.domain AND d.active
 WHERE n.hostname<>(SELECT hostname FROM settings) AND
 ((a.certificate='services' AND left(n.hostname,2)<>'*.') OR
 (a.certificate='wildcard' AND (n.hostname='*.'||a.domain OR
  left(n.hostname,length(n.hostname)-length(a.domain)-1) LIKE '%.%')));
CREATE TABLE acme_txt(zone_id text NOT NULL, record_id text PRIMARY KEY, expires_at timestamptz NOT NULL DEFAULT now()+interval '10 minutes');

CREATE TABLE team_unsubscribed(
 owner_id uuid,member_id uuid,mailbox_id uuid REFERENCES mailboxes ON DELETE CASCADE,
 FOREIGN KEY(owner_id,member_id) REFERENCES team_members ON DELETE CASCADE, PRIMARY KEY(member_id,mailbox_id)
);
