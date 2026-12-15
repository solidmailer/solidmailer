-- The installed web client can occupy a dedicated origin. A blank hostname
-- keeps webmail on the server root. Gate secrets never appear in settings.
ALTER TABLE settings ADD COLUMN webmail_hostname text NOT NULL DEFAULT '',
    ADD CONSTRAINT distinct_webmail_host CHECK (webmail_hostname='' OR webmail_hostname<>hostname);

ALTER TABLE management_access RENAME TO browser_access;
ALTER TABLE browser_access DROP COLUMN singleton,
    ADD COLUMN portal text NOT NULL DEFAULT 'management' PRIMARY KEY
        CHECK (portal IN ('management','webmail')),
    ADD UNIQUE(version);
ALTER TABLE browser_access ALTER COLUMN portal DROP DEFAULT;
INSERT INTO browser_access(portal) VALUES ('webmail');

ALTER TABLE management_access_sessions RENAME TO browser_access_sessions;
ALTER TABLE browser_access_sessions ADD CONSTRAINT gate_version
    FOREIGN KEY (access_version) REFERENCES browser_access(version) ON DELETE CASCADE;
CREATE INDEX browser_access_sessions_version ON browser_access_sessions(access_version);
