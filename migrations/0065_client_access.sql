-- Native client policies never affect the independent operator or webmail sign-in.
CREATE TABLE client_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    protocols text[] NOT NULL DEFAULT '{imap,smtp,pop3,jmap,caldav,carddav,webdav}',
    app_only boolean NOT NULL DEFAULT false
);
INSERT INTO client_policy DEFAULT VALUES;
ALTER TABLE users ADD COLUMN client_protocols text[] NOT NULL DEFAULT '{imap,smtp,pop3,jmap,caldav,carddav,webdav}',
    ADD COLUMN client_app_only boolean NOT NULL DEFAULT false;
ALTER TABLE app_passwords ADD COLUMN protocols text[] NOT NULL DEFAULT '{imap,smtp,pop3,jmap,caldav,carddav,webdav}',
    ADD COLUMN expires_at timestamptz, ADD COLUMN last_used timestamptz,
    ADD COLUMN last_protocol text;

CREATE INDEX app_passwords_by_owner_hash ON app_passwords(owner_id,secret_hash);

CREATE VIEW client_access AS
SELECT u.id, u.email, u.password_hash, u.client_protocols, p.protocols AS server_protocols,
       (p.app_only OR u.client_app_only OR EXISTS
           (SELECT FROM mail_factors f WHERE f.owner_id=u.id AND f.pending_until IS NULL)) AS app_only
FROM users u JOIN domains d ON d.name=u.domain CROSS JOIN client_policy p
WHERE u.active AND d.active;
