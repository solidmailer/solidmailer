-- Administrative identities and sign-ins are independent of mail and DAV.
-- Reject configured generation 5 databases before making any changes.
DO $$ BEGIN
 IF EXISTS(SELECT 1 FROM settings WHERE configured) THEN
  RAISE EXCEPTION 'Independent administrators require a fresh solidMailer installation. The existing installation was not converted.';
 END IF;
END $$;

CREATE TABLE server_admins (
    id uuid PRIMARY KEY,
    username text UNIQUE NOT NULL CHECK (username ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    display_name text NOT NULL,
    password_hash text NOT NULL,
    active boolean NOT NULL DEFAULT true,
    recovery_email text NOT NULL DEFAULT '',
    recovery_verified boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE VIEW console_accounts AS
    SELECT id, username AS login, display_name, password_hash, true AS is_server
      FROM server_admins WHERE active
    UNION ALL
    SELECT u.id, u.email, u.display_name, u.password_hash, false
      FROM users u WHERE u.active AND EXISTS (SELECT 1 FROM domain_admins d WHERE d.owner_id=u.id);

CREATE TABLE console_sessions (
    token_hash text PRIMARY KEY,
    principal uuid NOT NULL,
    expires_at timestamptz NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX console_principal ON console_sessions(principal);
CREATE INDEX console_expiry ON console_sessions(expires_at);

CREATE TABLE console_factors (
    principal uuid PRIMARY KEY,
    encrypted_seed bytea NOT NULL,
    pending_until timestamptz,
    enrolled_by text,
    last_step bigint,
    CHECK ((pending_until IS NULL) = (last_step IS NOT NULL))
);

CREATE TABLE console_recovery (
    administrator uuid PRIMARY KEY REFERENCES server_admins ON DELETE CASCADE,
    purpose text NOT NULL CHECK(purpose IN ('verify','reset')),
    code_hash text NOT NULL,
    expires_at timestamptz NOT NULL,
    sent_at timestamptz NOT NULL DEFAULT now()
);

-- Invalidate active administration access in the same commit as the change.
CREATE FUNCTION invalidate_console() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE subject uuid;
BEGIN
    IF TG_TABLE_NAME='domain_admins' THEN subject:=OLD.owner_id;
    ELSE subject:=OLD.id;
    END IF;
    DELETE FROM console_sessions WHERE principal=subject;
    IF TG_TABLE_NAME='server_admins' THEN
        DELETE FROM console_recovery WHERE administrator=subject;
    END IF;
    IF (TG_OP='DELETE' AND TG_TABLE_NAME<>'domain_admins') OR
        (TG_TABLE_NAME='domain_admins' AND NOT EXISTS(SELECT 1 FROM domain_admins WHERE owner_id=subject)) THEN
        DELETE FROM console_factors WHERE principal=subject;
    ELSE
        DELETE FROM console_factors WHERE principal=subject AND pending_until IS NOT NULL;
    END IF;
    RETURN OLD;
END $$;
CREATE TRIGGER invalidate_server_admin AFTER DELETE OR UPDATE OF active,password_hash,username ON server_admins
    FOR EACH ROW EXECUTE FUNCTION invalidate_console();
CREATE TRIGGER invalidate_delegate AFTER DELETE OR UPDATE OF active,password_hash,email ON users
    FOR EACH ROW EXECUTE FUNCTION invalidate_console();
CREATE TRIGGER invalidate_grant AFTER DELETE ON domain_admins
    FOR EACH ROW EXECUTE FUNCTION invalidate_console();

CREATE TABLE server_alerts (
    category text PRIMARY KEY,
    sent_at timestamptz NOT NULL
);
ALTER TABLE settings ADD COLUMN timezone text NOT NULL DEFAULT 'UTC',
    ADD COLUMN notification_email text NOT NULL DEFAULT '';
ALTER TABLE domains ADD COLUMN assign_service_addresses boolean NOT NULL DEFAULT false,
    ADD COLUMN dns_revision uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN dns_passed_at timestamptz;
