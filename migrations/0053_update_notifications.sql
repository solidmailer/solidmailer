-- Contact the release service automatically only after explicit opt-in.
ALTER TABLE operations ADD COLUMN checked_release_at timestamptz;
ALTER TABLE operations ALTER COLUMN categories SET DEFAULT ARRAY['storage','delivery','certificates','backup','services'];
UPDATE operations SET categories=array_remove(categories,'updates');

