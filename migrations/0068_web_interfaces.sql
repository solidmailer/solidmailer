-- Keep the existing public listener and hostname choices on upgrades.
ALTER TABLE settings
    ADD COLUMN panel_enabled boolean NOT NULL DEFAULT true,
    ADD COLUMN panel_management boolean NOT NULL DEFAULT true,
    ADD COLUMN panel_local_only boolean NOT NULL DEFAULT false,
    ADD COLUMN panel_until timestamptz,
    ADD COLUMN panel_recovery_until timestamptz,
    ADD COLUMN webmail_enabled boolean NOT NULL DEFAULT true,
    ADD COLUMN interface_revision uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD CONSTRAINT panel_route CHECK (admin_on_https OR panel_management),
    ADD CONSTRAINT panel_local CHECK (NOT panel_local_only OR (panel_management AND NOT admin_on_https));

-- Previously the API shared the public panel switch. Copy that restriction
-- once so later panel changes can neither expose nor interrupt automation.
ALTER TABLE api_access ADD COLUMN public_https boolean NOT NULL DEFAULT true;
UPDATE api_access SET public_https=(SELECT admin_on_https FROM settings WHERE singleton);
