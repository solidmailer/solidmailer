-- Earlier releases allowed deleting folders needed for delivery and webmail.
-- Restore only missing roles. Never take over an existing user folder by name.
WITH required(priority, role, label) AS (
    VALUES (1, 'sent', 'Sent'), (2, 'junk', 'Junk'),
           (3, 'drafts', 'Drafts'), (4, 'trash', 'Trash')
), missing AS (
    SELECT u.id AS owner_id, r.role, r.label,
           row_number() OVER (PARTITION BY u.id ORDER BY r.priority) AS needed
    FROM users u CROSS JOIN required r
    WHERE NOT EXISTS (SELECT 1 FROM mailboxes m WHERE m.owner_id=u.id AND m.role=r.role)
), created AS (
    INSERT INTO mailboxes (id, owner_id, role, name)
    SELECT gen_random_uuid(), x.owner_id, x.role, candidate.name
    FROM missing x CROSS JOIN LATERAL (
        SELECT CASE WHEN n=1 THEN x.label ELSE x.label || ' (' || n || ')' END AS name
        FROM generate_series(1,1000) n
        WHERE NOT EXISTS (
            SELECT 1 FROM mailboxes m WHERE m.owner_id=x.owner_id
            AND m.name=CASE WHEN n=1 THEN x.label ELSE x.label || ' (' || n || ')' END
        )
        ORDER BY n LIMIT 1
    ) candidate
    WHERE x.needed + (SELECT count(*) FROM mailboxes m WHERE m.owner_id=x.owner_id) <= 1000
    RETURNING owner_id, id
), logged AS (
    INSERT INTO changes (owner_id, entity, object_id, operation)
    SELECT owner_id, 'Mailbox', id::text, 'created' FROM created
    RETURNING owner_id, seq
)
UPDATE users u SET change_seq=events.last_seq
FROM (SELECT owner_id, max(seq) AS last_seq FROM logged GROUP BY owner_id) events
WHERE events.owner_id=u.id;
