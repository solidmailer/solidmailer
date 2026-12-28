-- A previous all-clear only checked the literal public key. Require a fresh
-- encoding-aware check before displaying a cached DNS success after upgrade.
UPDATE domains SET dns_passed_at = NULL, dns_revision = gen_random_uuid()
WHERE dns_passed_at IS NOT NULL;
