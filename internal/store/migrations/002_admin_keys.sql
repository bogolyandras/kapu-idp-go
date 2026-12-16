-- Admin keys authenticate automation (e.g. Terraform) against the admin API.
-- Only the SHA-256 hash of the key is stored. name is unique across revoked
-- keys too, so `admin-key revoke <name>` is unambiguous.
CREATE TABLE admin_keys (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL UNIQUE,
    key_hash   TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    revoked_at INTEGER
);
