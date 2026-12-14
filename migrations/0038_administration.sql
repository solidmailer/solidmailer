CREATE TABLE dns_identity (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    ipv4 inet,
    ipv6 inet,
    CHECK (ipv4 IS NULL OR family(ipv4)=4),
    CHECK (ipv6 IS NULL OR family(ipv6)=6)
);
INSERT INTO dns_identity(singleton) VALUES(true);

CREATE TABLE external_integrations (
    provider text PRIMARY KEY CHECK(provider='cloudflare'),
    encrypted_token bytea NOT NULL,
    version uuid NOT NULL DEFAULT gen_random_uuid(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE log_policy (
    category text PRIMARY KEY,
    enabled boolean NOT NULL DEFAULT true,
    min_level smallint NOT NULL DEFAULT 20 CHECK(min_level IN(10,20,30,40)),
    retention_days integer NOT NULL DEFAULT 14 CHECK(retention_days BETWEEN 1 AND 365)
);
INSERT INTO log_policy(category) VALUES
('system'),('authentication'),('administration'),('delivery'),('tls'),
('smtp'),('imap'),('pop3'),('http'),('dns');
UPDATE log_policy SET retention_days=30 WHERE category IN('administration','authentication');

CREATE TABLE log_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    max_rows integer NOT NULL DEFAULT 20000 CHECK(max_rows BETWEEN 100 AND 100000),
    max_bytes bigint NOT NULL DEFAULT 20971520 CHECK(max_bytes BETWEEN 1048576 AND 268435456)
);
INSERT INTO log_settings(singleton) VALUES(true);

CREATE TABLE server_events (
    id bigserial PRIMARY KEY,
    category text NOT NULL REFERENCES log_policy(category),
    level smallint NOT NULL CHECK(level IN(10,20,30,40)),
    message text NOT NULL CHECK(octet_length(message)<=1024),
    fields jsonb NOT NULL DEFAULT '{}' CHECK(octet_length(fields::text)<=2048),
    size_bytes integer GENERATED ALWAYS AS
      (octet_length(message)+octet_length(fields::text)+96) STORED,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX server_events_category_time ON server_events(category,created_at);

CREATE FUNCTION capture_admin_audit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS(SELECT 1 FROM log_policy WHERE category='administration' AND enabled AND min_level<=20) THEN
        RETURN NULL;
    END IF;
    INSERT INTO server_events(category,level,message,fields)
    VALUES('administration',20,left(NEW.action,128),jsonb_build_object('target',left(NEW.target,256)));
    RETURN NEW;
END;
$$;
CREATE TRIGGER capture_admin_audit BEFORE INSERT ON audit_log
FOR EACH ROW EXECUTE FUNCTION capture_admin_audit();
