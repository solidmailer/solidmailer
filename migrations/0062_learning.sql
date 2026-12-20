ALTER TABLE spam_reports ADD COLUMN features bigint[] NOT NULL DEFAULT '{}';
CREATE INDEX spam_reports_samples ON spam_reports(owner_id,created_at DESC,id DESC);
CREATE TABLE junk_verdicts (
 message uuid PRIMARY KEY REFERENCES messages ON DELETE CASCADE,
 reason text NOT NULL, score real NOT NULL, junk boolean NOT NULL
);
ALTER TABLE queue ADD COLUMN local_verdict jsonb;
