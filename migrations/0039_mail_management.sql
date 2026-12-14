-- Additive for installations upgrading within compatibility generation 5.
ALTER TABLE domains ADD COLUMN plus_addressing boolean NOT NULL DEFAULT true,
    ADD COLUMN catch_all uuid REFERENCES users ON DELETE SET NULL;
CREATE TABLE domain_admins (
    domain text REFERENCES domains ON DELETE CASCADE,
    owner_id uuid REFERENCES users ON DELETE CASCADE,
    PRIMARY KEY (domain, owner_id)
);
CREATE INDEX domain_admin_owner ON domain_admins(owner_id);

ALTER TABLE aliases ADD COLUMN receive boolean NOT NULL DEFAULT true,
    ADD COLUMN send_as boolean NOT NULL DEFAULT true,
    ADD COLUMN expires_at timestamptz;
CREATE INDEX alias_owner ON aliases(owner_id);
CREATE VIEW sending_aliases AS SELECT address,owner_id FROM aliases
    WHERE send_as AND (expires_at IS NULL OR expires_at>now());

CREATE TABLE mail_rules (
    owner_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE,
    sieve text NOT NULL DEFAULT '' CHECK(octet_length(sieve)<=16384),
    vacation text NOT NULL DEFAULT '' CHECK(octet_length(vacation)<=8192),
    subject text NOT NULL DEFAULT '',
    starts_at timestamptz,
    ends_at timestamptz,
    days integer NOT NULL DEFAULT 7 CHECK(days BETWEEN 1 AND 30)
);
CREATE TABLE vacation_history (
    owner_id uuid REFERENCES users ON DELETE CASCADE,
    sender_hash text NOT NULL,
    replied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(owner_id,sender_hash)
);
CREATE INDEX vacation_window ON vacation_history(owner_id,replied_at);
-- A standalone address has a responsible local account for quota and notices.
-- A mailbox route follows its owner through renames.
CREATE TABLE forward_routes (
    address text PRIMARY KEY,
    owner_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    standalone boolean NOT NULL,
    keep_copy boolean NOT NULL,
    CHECK (NOT (standalone AND keep_copy))
);
CREATE INDEX route_owner ON forward_routes(owner_id);
CREATE TABLE forward_targets (
    address text REFERENCES forward_routes ON UPDATE CASCADE ON DELETE CASCADE,
    destination text NOT NULL,
    local_id uuid REFERENCES users ON DELETE RESTRICT,
    verified boolean NOT NULL,
    challenge text,
    issued_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(address,destination)
);
CREATE INDEX forward_destination ON forward_targets(local_id);
CREATE TABLE forward_receipts (
    address text PRIMARY KEY,
    owner_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
    expires_at timestamptz NOT NULL DEFAULT now()+interval '10 days'
);
CREATE INDEX forward_expiry ON forward_receipts(expires_at);

-- A known but disabled address must never fall through to a plus base or catch-all.
CREATE FUNCTION sm_recipient(addr text)
RETURNS TABLE (account uuid, kind text, matched text)
LANGUAGE plpgsql STABLE AS $$
DECLARE
    host text := split_part(addr,'@',2);
    base text := split_part(split_part(addr,'@',1),'+',1);
    candidate text := addr;
    settings domains%ROWTYPE;
    allowed bool;
BEGIN
    SELECT * INTO settings FROM domains d WHERE d.name=host AND d.active;
    IF NOT FOUND THEN RETURN; END IF;
    LOOP
        SELECT u.id,u.active INTO account,allowed FROM users u WHERE u.email=candidate;
        IF FOUND THEN
            IF allowed THEN kind:='mailbox'; matched:=candidate; RETURN NEXT; END IF;
            RETURN;
        END IF;
        SELECT a.owner_id,u.active AND a.receive AND (a.expires_at IS NULL OR a.expires_at>now())
            INTO account,allowed FROM aliases a JOIN users u ON a.owner_id=u.id WHERE a.address=candidate;
        IF FOUND THEN
            IF allowed THEN kind:='alias'; matched:=candidate; RETURN NEXT; END IF;
            RETURN;
        END IF;
        SELECT r.owner_id,u.active AND EXISTS(SELECT 1 FROM forward_targets t
            LEFT JOIN users target ON target.id=t.local_id WHERE t.address=r.address AND t.verified
            AND (target.active OR (t.local_id IS NULL AND NOT EXISTS
                (SELECT 1 FROM domains WHERE name=split_part(t.destination,'@',2)))))
            INTO account,allowed FROM forward_routes r JOIN users u ON u.id=r.owner_id
            WHERE r.address=candidate AND r.standalone;
        IF FOUND THEN
            IF allowed THEN kind:='forwarder'; matched:=candidate; RETURN NEXT; END IF;
            RETURN;
        END IF;
        IF candidate=addr AND split_part(addr,'@',1) LIKE 'srs0=%' THEN
            SELECT f.owner_id INTO account FROM forward_receipts f JOIN users u ON u.id=f.owner_id
                WHERE f.address=addr AND f.expires_at>now() AND u.active;
            IF FOUND THEN kind:='receipt'; matched:=addr; RETURN NEXT; END IF;
            RETURN;
        END IF;
        EXIT WHEN candidate<>addr OR NOT settings.plus_addressing OR base='' OR position('+' in split_part(addr,'@',1))=0;
        candidate := base||'@'||host;
    END LOOP;
    IF EXISTS (SELECT 1 FROM users WHERE id=settings.catch_all AND active) THEN
        account:=settings.catch_all; kind:='catch'; matched:=addr; RETURN NEXT;
    END IF;
END $$;

CREATE FUNCTION sm_delegable(account uuid, managed text[]) RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS(SELECT 1 FROM users u WHERE u.id=account AND u.role='user' AND u.domain=ANY(managed)
    AND NOT EXISTS(SELECT 1 FROM domain_admins WHERE owner_id=account)
    AND NOT EXISTS(SELECT 1 FROM aliases WHERE owner_id=account AND NOT (split_part(address,'@',2)=ANY(managed)))
    AND NOT EXISTS(SELECT 1 FROM forward_routes WHERE owner_id=account AND standalone AND NOT (split_part(address,'@',2)=ANY(managed))))
$$;
ALTER TABLE queue ADD COLUMN automation text;

ALTER TABLE users ADD COLUMN default_sender text;
ALTER TABLE forward_routes ADD COLUMN last_test timestamptz;
ALTER TABLE aliases ADD COLUMN expiry_reported boolean NOT NULL DEFAULT false;
CREATE INDEX alias_expiry ON aliases(expires_at) WHERE NOT expiry_reported AND send_as;
CREATE INDEX vacation_expiry ON vacation_history(replied_at);
