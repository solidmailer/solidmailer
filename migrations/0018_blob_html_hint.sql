-- Keep the MAPI best-body hint outside potentially multi-megabyte JSON body
-- indexes. NULL marks legacy rows for the bounded MIME metadata backfill.
ALTER TABLE blob_mail_index ADD COLUMN has_html BOOLEAN;
