-- Offline clients receive server-namespace IDs before their objects exist.
-- Keeping only the still-free intervals makes every successful claim permanent:
-- a later deletion or history compaction cannot make an ID available again.
CREATE FUNCTION sm_mapi_id_ranges_valid(value int8multirange) RETURNS boolean
 LANGUAGE SQL IMMUTABLE STRICT PARALLEL SAFE AS $$
 SELECT count(*)<=4096
  AND COALESCE(bool_and(NOT lower_inf(item) AND NOT upper_inf(item)
   AND lower(item)>=1 AND upper(item)<=281474976710656),true)
  AND COALESCE(sum(upper(item)::numeric-lower(item)::numeric),0)<=4194304
 FROM unnest(value) AS ranges(item)
$$;

CREATE TABLE mapi_client_ids (
 owner_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 replica_id UUID NOT NULL CHECK(replica_id<>'00000000-0000-0000-0000-000000000000'),
 free_ids int8multirange NOT NULL DEFAULT '{}',
 CONSTRAINT mapi_client_id_bounds CHECK(sm_mapi_id_ranges_valid(free_ids))
);
