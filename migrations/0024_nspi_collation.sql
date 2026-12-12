-- NSPI requires at least one linguistic locale, rather than byte ordering.
-- Standard PostgreSQL distribution packages include ICU support.
CREATE COLLATION sm_nspi_display_name (provider=icu,locale='en-US',deterministic=true);
DROP INDEX users_nspi_order;
CREATE INDEX users_nspi_order ON users(lower(display_name) COLLATE sm_nspi_display_name,email COLLATE "C",nspi_id);
