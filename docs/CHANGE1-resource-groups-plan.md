# CHANGE1: resource groups and the `groups` claim

**Status: planned, not implemented.** Nothing here works against the current server. Two companion documents describe the API change for its consumers:

- [`CHANGE1-admin-api-frontend.md`](CHANGE1-admin-api-frontend.md), for the admin web app (`admin:users`).
- [`CHANGE1-admin-api-terraform.md`](CHANGE1-admin-api-terraform.md), for the Terraform provider (`admin:config`).

## Goal

Apps such as Forgejo or Grafana map IdP groups to their own permissions (admin, team, organisation). Kapu should be able to release a `groups` claim, and a user's groups should differ per app, so that one user can be admin on `forgejo-a` and a plain user on `forgejo-b`.

## Design

A **group** is a label that a **resource** defines, the same way it defines scopes. A **role** lists the scopes and the groups it grants. A user holds roles on resources (already the case), so the user's groups on a resource are the groups of the roles they hold there.

```
resource forgejo-a
  scopes: forgejo-a:login
  groups: admin, user
  roles:  admin  -> scopes [forgejo-a:login], groups [admin, user]
          member -> scopes [forgejo-a:login], groups [user]
```

- Group names are unique **per resource**, not globally (unlike scope names). `admin` may exist on many resources. That is what separates the instances.
- The claim carries the plain name: `"groups": ["admin", "user"]`. Forgejo's `--admin-group admin` then works with no prefix.
- Groups are labels only. They grant nothing inside Kapu. Scopes still decide the token's audience and what a resource server may do.
- No group table for users: a user's groups are derived from `user_roles`, so assignments (`PUT /users/{id}/roles/{resource}/{role}`) are unchanged.

### When the claim is released

The claim appears only if **all** of these hold:

1. The granted scopes include `groups` (the client opts in, like `email`) and `openid`.
2. They also include a scope of one resource. The server finds the resource from its scopes, because a token is for at most one resource (`tokenAudience`). With no resource scope there is no resource to take groups from, so the claim is omitted.
3. The user holds at least one role with groups on that resource.

If the claim would be empty it is omitted, not sent as `[]`. Machine tokens (`client_credentials`) have no user and never get groups.

A Forgejo client is therefore registered with scopes `openid profile email groups forgejo-a:login`, and requests the same.

`groups` is a plain OIDC scope, not owned by a resource. Reject a resource scope called `groups` (it would make the scope an owned one), and add `groups` to `scopes_supported` and `claims_supported` in discovery.

### Where it is released

- **ID token** (from `authorization_code` and from `refresh_token`).
- **`/userinfo`**.

Both are computed from the database at issue time. A role removed from a user therefore disappears from the groups at the next refresh or the next `/userinfo` call. Refresh already revokes the token family when the user no longer holds a granted scope.

## Schema: migration `009_resource_groups.sql`

A new table and a join table. No data migration: existing resources and roles simply have no groups. Never edit an applied migration.

```sql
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
```

`grp` because `group` is reserved in SQL. There is deliberately no unique index on `resource_groups(name)`; compare `006_unique_scope_names.sql`. Check the column names against `role_scopes` in `005_resources.sql` when writing the file.

## Code changes

1. **`internal/store/resources.go`**
   - `Resource` gets `Groups []string`; `Role` gets `Groups []string`.
   - Create, replace and load resources write and read both new tables in the same transaction as scopes and roles.
   - New `UserGroups(ctx, userID, resourceID) ([]string, error)`: the distinct groups of the user's roles on that resource, sorted. Same shape as `UserScopes`.
2. **`internal/service/resources.go`**
   - `CreateResourceParams` gets `Groups`; `RoleParams` gets `Groups`.
   - Validate group names (same character rules as role names, de-duplicated). Every group a role lists must be declared in the resource's `groups` (else `ErrInvalid`, `400`), the same check `validateRoles` does for role scopes.
   - Reject a resource scope named `groups`.
3. **`internal/service/admin.go`**, `PutResource`: nothing new to guard. `PUT` replaces the whole definition, so dropping a group means dropping it from every role in the same body. Only the declared-groups check above applies. (Unlike scopes, no client lists groups, so there is no "still in use" rule.)
4. **`internal/service/jwt.go`**
   - `mintIDToken` takes the granted scope string (the auth code and the refresh token both have it) and adds `groups` when the rules above hold.
   - `UserInfo` returns the groups, resolved from the token's scopes and `sub`.
   - One helper, `s.userGroups(ctx, userID, scopes)`: find the resource through `ScopeOwners`, return nil unless `groups` and `openid` are in the scopes, else `st.UserGroups`.
5. **`internal/web/oidc.go`**: `/userinfo` writes `groups` when present. Discovery lists the scope and claim.
6. **`internal/admin/handlers.go`**
   - `roleBody` and the resource body get `groups`; the resource response includes both.
   - New read-only `GET /users/{id}/groups` (scope `admin:users`): the effective groups, for the admin app. See the frontend document.
7. **Docs**: `docs/admin-api.md`, `README.md` (claims section, ID token paragraph), `docs/integration.md` (a Forgejo example), and `AGENTS.md`. In `AGENTS.md` change "no `roles` claim" to say that there is still no `roles` claim, but groups are released through `groups`.

## Tests

- Store: groups round-trip; a role cannot reference a group of another resource; `UserGroups` returns the union over several roles and nothing for another resource; deleting a resource or role cascades.
- Service: role listing an undeclared group is `400`; `groups` as a resource scope is refused; `PUT` with the same body is idempotent.
- Token: ID token and `/userinfo` carry `groups` with `openid groups forgejo-a:login`; omitted without the `groups` scope, without a resource scope, for a user with no groups, and for `client_credentials`. Two resources with the same group name each release only their own. A refresh after a role is removed drops the group.
- Admin API: shapes in both companion documents, including the `403` on the built-in resource.

## Compatibility

- Additive for readers: new fields appear in responses; existing consumers ignore them.
- **Replace semantics matter.** `PUT /resources/{id}` replaces the whole resource, and a body without `groups` means "no groups". A Terraform provider that predates this change and re-applies a resource would clear its groups. Upgrade the provider before defining groups, and do not run an old provider against a database that has them.
- The server rejects unknown fields, so a new provider talking to an old server fails with `400` rather than silently dropping groups. Deploy the server first.

## Open points

- Whether to also release a `roles` claim (role names). Not planned: scopes and groups cover the known use cases.
- Group nesting or a group that grants roles (instead of assigning roles per user) is not planned.
- A group's visibility per client needs nothing extra: a client can only name scopes of the resource it lists, so it only ever receives that resource's groups.
