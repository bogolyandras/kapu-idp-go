-- Grants a client may use at /token (space-separated): authorization_code,
-- refresh_token, client_credentials. Existing clients get what their scopes imply.
ALTER TABLE clients ADD COLUMN grant_types TEXT NOT NULL DEFAULT 'authorization_code';
UPDATE clients SET grant_types = 'client_credentials' WHERE scopes = 'admin:config';
UPDATE clients SET grant_types = 'authorization_code refresh_token'
 WHERE scopes <> 'admin:config' AND (' ' || scopes || ' ') LIKE '% offline_access %';

-- auth_time is carried through rotation for the ID token's auth_time claim.
-- code_hash links a refresh token to the authorization code it came from, so
-- replaying that code can revoke it.
ALTER TABLE refresh_tokens ADD COLUMN auth_time INTEGER NOT NULL DEFAULT 0;
ALTER TABLE refresh_tokens ADD COLUMN code_hash TEXT;
CREATE INDEX refresh_tokens_code_hash ON refresh_tokens(code_hash);
