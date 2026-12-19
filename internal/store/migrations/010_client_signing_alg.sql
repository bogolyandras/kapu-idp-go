-- Which key signs a client's tokens. NULL = the server default (KAPU_SIGNING_ALG).
ALTER TABLE clients ADD COLUMN signing_alg TEXT
    CHECK (signing_alg IN ('ES256', 'RS256'));

-- At most one active signing key per algorithm.
CREATE UNIQUE INDEX signing_keys_one_active_per_alg ON signing_keys(alg) WHERE active = 1;
