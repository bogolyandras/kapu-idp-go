-- A resource is an API that tokens are issued for; audience is the token's
-- `aud` claim. builtin rows (the admin API) cannot be deleted.
CREATE TABLE resources (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    audience   TEXT NOT NULL UNIQUE,
    builtin    INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);

CREATE TABLE resource_scopes (
    resource_id TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    PRIMARY KEY (resource_id, name)
);

CREATE TABLE resource_roles (
    resource_id TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    PRIMARY KEY (resource_id, name)
);

-- The scopes a role grants. Both the role and the scope must belong to the same resource.
CREATE TABLE role_scopes (
    resource_id TEXT NOT NULL,
    role        TEXT NOT NULL,
    scope       TEXT NOT NULL,
    PRIMARY KEY (resource_id, role, scope),
    FOREIGN KEY (resource_id, role)  REFERENCES resource_roles(resource_id, name)  ON DELETE CASCADE,
    FOREIGN KEY (resource_id, scope) REFERENCES resource_scopes(resource_id, name) ON DELETE CASCADE
);

-- Which roles a user holds on which resource.
CREATE TABLE user_roles (
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    resource_id TEXT NOT NULL,
    role        TEXT NOT NULL,
    PRIMARY KEY (user_id, resource_id, role),
    FOREIGN KEY (resource_id, role) REFERENCES resource_roles(resource_id, name) ON DELETE CASCADE
);
CREATE INDEX user_roles_resource ON user_roles(resource_id, role);
