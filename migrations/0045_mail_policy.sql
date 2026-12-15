-- State-bound rewrite tokens only route to the responsible local owner.
ALTER TABLE forward_receipts ADD COLUMN original_sender text NOT NULL DEFAULT '';
CREATE OR REPLACE FUNCTION sm_recipient(addr text)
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
        IF candidate=addr AND split_part(addr,'@',1) SIMILAR TO 'srs[01]=%' THEN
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


CREATE TABLE dkim_rotation (
    domain text PRIMARY KEY REFERENCES domains(name) ON DELETE CASCADE,
    selector text NOT NULL,
    public_key text NOT NULL,
    private_key text,
    created_at timestamptz NOT NULL DEFAULT now(),
    retire_at timestamptz
);
CREATE TABLE aggregate_reports (
    domain text NOT NULL REFERENCES domains ON DELETE CASCADE,
    reporter text NOT NULL,
    report_id text NOT NULL,
    period_start timestamptz NOT NULL,
    period_end timestamptz NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now(),
    sources jsonb NOT NULL,
    total bigint NOT NULL, passed bigint NOT NULL,
    PRIMARY KEY (domain,reporter,report_id)
);
CREATE INDEX aggregate_age ON aggregate_reports(received_at);
