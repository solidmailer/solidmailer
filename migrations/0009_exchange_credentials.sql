ALTER TABLE app_passwords ADD COLUMN ntlm_verifier BYTEA;
ALTER TABLE app_passwords ADD CONSTRAINT app_passwords_encrypted_verifier
    CHECK (ntlm_verifier IS NULL OR octet_length(ntlm_verifier)=45);
