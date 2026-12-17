-- When a signing key was retired by a rotation. Retired keys stay in the JWKS
-- until the longest token signed with them has expired, then they are deleted.
ALTER TABLE signing_keys ADD COLUMN retired_at INTEGER;
