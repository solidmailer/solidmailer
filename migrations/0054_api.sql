-- Automation access stays independent of browser and mailbox sign-in.
CREATE TABLE api_access (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL DEFAULT false,
    basic_username text NOT NULL DEFAULT '',
    password_hash text,
    allowed_ips text[] NOT NULL DEFAULT '{}' CHECK (cardinality(allowed_ips) <= 128),
    requests_per_minute integer NOT NULL DEFAULT 60 CHECK (requests_per_minute BETWEEN 1 AND 6000),
    revision uuid NOT NULL DEFAULT gen_random_uuid(),
    CHECK ((basic_username = '') = (password_hash IS NULL))
);
INSERT INTO api_access DEFAULT VALUES;

CREATE TABLE api_keys (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    admin_id uuid NOT NULL REFERENCES server_admins ON DELETE CASCADE,
    name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 80),
    secret_hash text NOT NULL UNIQUE,
    scope text NOT NULL DEFAULT 'admin_read' CHECK (scope IN
        ('admin_read','admin_write','mail_read','mail_send','mail_read_send','webmail')),
    mailbox_id uuid REFERENCES users ON DELETE CASCADE,
    CHECK ((mailbox_id IS NULL) = (scope IN ('admin_read','admin_write'))),
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Re-enabling a former administrator must not reactivate old keys.
CREATE FUNCTION revoke_admin_api_keys() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM api_keys WHERE admin_id=OLD.id;
    RETURN NEW;
END $$;
CREATE TRIGGER revoke_admin_api_keys AFTER UPDATE OF active ON server_admins
    FOR EACH ROW WHEN (NOT NEW.active) EXECUTE FUNCTION revoke_admin_api_keys();

-- A renamed or suspended mailbox needs a fresh grant from its administrator.
CREATE FUNCTION revoke_mailbox_api_keys() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM api_keys WHERE mailbox_id=OLD.id;
    RETURN NEW;
END $$;
CREATE TRIGGER revoke_mailbox_api_keys AFTER UPDATE OF active,email ON users
    FOR EACH ROW WHEN (NOT NEW.active OR NEW.email<>OLD.email)
    EXECUTE FUNCTION revoke_mailbox_api_keys();
