-- Where RP-initiated logout may send the browser afterwards. Compared by exact
-- string match, like redirect URIs.
CREATE TABLE client_post_logout_uris (
    client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    uri       TEXT NOT NULL,
    PRIMARY KEY (client_id, uri)
);
