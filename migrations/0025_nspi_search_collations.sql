-- Search precision is independent of the stable directory table ordering.
-- PostgreSQL 19 supports LIKE with ICU nondeterministic collations.
CREATE COLLATION sm_nspi_search_case (provider=icu,locale='en-US-u-ks-level2',deterministic=false);
CREATE COLLATION sm_nspi_search_accents (provider=icu,locale='en-US-u-ks-level1-kc-true',deterministic=false);
CREATE COLLATION sm_nspi_search_loose (provider=icu,locale='en-US-u-ks-level1',deterministic=false);
