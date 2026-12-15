ALTER TABLE settings ADD COLUMN admin_hostname text NOT NULL DEFAULT '',
    ADD COLUMN admin_on_https boolean NOT NULL DEFAULT true;
CREATE TABLE webmail_hosts (
    hostname text PRIMARY KEY,
    domain text REFERENCES domains ON DELETE CASCADE,
    title text NOT NULL DEFAULT '',
    logo text NOT NULL DEFAULT '',
    background text NOT NULL DEFAULT ''
);
CREATE TABLE host_certificates (
    hostname text PRIMARY KEY,
    mode text NOT NULL CHECK(mode IN ('automatic','manual')),
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    certificate text,
    encrypted_key bytea,
    expires_at timestamptz,
    next_order timestamptz NOT NULL DEFAULT now(),
    status text NOT NULL DEFAULT 'pending',
    CHECK((certificate IS NULL)=(encrypted_key IS NULL))
);
CREATE TABLE certificate_history (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    hostname text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    result text NOT NULL
);
CREATE VIEW browser_names AS
    SELECT webmail_hostname AS hostname FROM settings WHERE webmail_hostname<>''
    UNION SELECT admin_hostname FROM settings WHERE admin_hostname<>''
    UNION SELECT w.hostname FROM webmail_hosts w LEFT JOIN domains d ON w.domain=d.name WHERE w.domain IS NULL OR d.active
    UNION SELECT 'mta-sts.'||s.domain FROM sts_domains s JOIN domains d ON d.name=s.domain WHERE d.active;

CREATE FUNCTION sm_cert_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tls_status IS DISTINCT FROM OLD.tls_status THEN
        INSERT INTO certificate_history(hostname,result) VALUES(NEW.hostname,NEW.tls_status);
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER primary_cert_history AFTER UPDATE OF tls_status ON settings
    FOR EACH ROW EXECUTE FUNCTION sm_cert_history();
