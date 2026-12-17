-- A scope name identifies exactly one resource, so the scopes in a token (which
-- carries no resource field) determine its audience.
CREATE UNIQUE INDEX resource_scopes_name ON resource_scopes(name);
