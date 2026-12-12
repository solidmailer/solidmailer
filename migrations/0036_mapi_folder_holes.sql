-- Older readers do not enforce a client's per-folder unused-ID declarations.
DO $$ BEGIN
 IF NOT pg_try_advisory_xact_lock(6002544335790233170) THEN
  RAISE EXCEPTION 'Stop other solidMailer processes before updating the database compatibility generation'
   USING ERRCODE='55000';
 END IF;
END $$;

CREATE FUNCTION sm_mapi_range_count(value int8multirange) RETURNS bigint
 LANGUAGE SQL IMMUTABLE STRICT PARALLEL SAFE AS $$
 SELECT count(*) FROM unnest(value)
$$;

CREATE FUNCTION sm_mapi_issued_ranges_valid(value int8multirange) RETURNS boolean
 LANGUAGE SQL IMMUTABLE STRICT PARALLEL SAFE AS $$
 SELECT count(*)<=131072
  AND COALESCE(bool_and(NOT lower_inf(item) AND NOT upper_inf(item)
   AND lower(item)>=1 AND upper(item)<=281474976710656),true)
 FROM unnest(value) AS ranges(item)
$$;

ALTER TABLE mapi_client_ids ADD COLUMN issued_ids int8multirange NOT NULL DEFAULT '{}';
-- Before the first public release only the remaining unused reservations are
-- provable. Do not invent allocation provenance for already consumed old IDs.
UPDATE mapi_client_ids SET issued_ids=free_ids;
ALTER TABLE mapi_client_ids ADD CONSTRAINT mapi_issued_id_bounds
 CHECK(sm_mapi_issued_ranges_valid(issued_ids) AND free_ids <@ issued_ids);

CREATE TABLE mapi_folder_holes (
 owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 folder_id BIGINT NOT NULL REFERENCES exchange_objects(id) ON DELETE CASCADE,
 replica_id UUID NOT NULL CHECK(replica_id<>'00000000-0000-0000-0000-000000000000'),
 ranges int8multirange NOT NULL,
 PRIMARY KEY(owner_id,folder_id),
 CONSTRAINT mapi_folder_hole_bounds CHECK(sm_mapi_issued_ranges_valid(ranges)
  AND sm_mapi_range_count(ranges)<=4096 AND NOT isempty(ranges))
);

UPDATE database_identity SET id=gen_random_uuid() WHERE singleton;
UPDATE settings SET database_schema=5 WHERE singleton;
