-- A group is a label a resource defines (like a scope), released as the
-- `groups` claim. Names are unique per resource only, not globally.
CREATE TABLE resource_groups (
    resource_id TEXT NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    PRIMARY KEY (resource_id, name)
);

-- The groups a role grants. Both the role and the group must belong to the same resource.
CREATE TABLE role_groups (
    resource_id TEXT NOT NULL,
    role        TEXT NOT NULL,
    grp         TEXT NOT NULL,
    PRIMARY KEY (resource_id, role, grp),
    FOREIGN KEY (resource_id, role) REFERENCES resource_roles(resource_id, name)  ON DELETE CASCADE,
    FOREIGN KEY (resource_id, grp)  REFERENCES resource_groups(resource_id, name) ON DELETE CASCADE
);
