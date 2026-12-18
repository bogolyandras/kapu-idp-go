# CHANGE1: admin API changes for the web frontend

**Status: planned, not implemented.** This is a delta to [`admin-api.md`](admin-api.md) and [`admin-frontend.md`](admin-frontend.md) for the admin web app (scope `admin:users`). Background and design are in [`CHANGE1-resource-groups-plan.md`](CHANGE1-resource-groups-plan.md). Do not build against it until the server ships it.

## What changes for the frontend

Resources and roles now also carry **groups**: labels that apps such as Forgejo read from the `groups` claim. The frontend does **not** manage groups directly. It assigns roles as before, and a role may now grant groups as well as scopes. Group definitions are created by Terraform with the resource.

The frontend's job is to show what a role grants, so that an operator picking a role sees "this gives scopes X and groups Y".

## Changed responses

### Resource (`GET /resources`, `GET /resources/{id}`)

Resources gain `groups`, and each role gains `groups`. Both are always arrays (never `null`), `[]` when empty.

```json
{"id": "forgejo-a", "name": "Forgejo A", "audience": "https://git-a.example.com", "builtin": false,
 "scopes": ["forgejo-a:login"],
 "groups": ["admin", "user"],
 "roles": [
   {"name": "admin",  "scopes": ["forgejo-a:login"], "groups": ["admin", "user"]},
   {"name": "member", "scopes": ["forgejo-a:login"], "groups": ["user"]}
 ],
 "created_at": "2026-12-18T10:00:00Z"}
```

The built-in `admin` resource has `"groups": []` and its roles have none. Treat the field as optional when reading, in case the frontend runs against an older server.

Group names are only unique **within a resource**. Two resources may both have a group `admin`, so always show a group together with its resource.

## New route

| Route | Scope | Notes |
|---|---|---|
| `GET /users/{id}/groups` | users | The user's effective groups, derived from their roles. Read-only. |

```json
{"groups": [{"resource": "forgejo-a", "group": "admin"}, {"resource": "forgejo-a", "group": "user"}]}
```

Sorted by resource, then group. An empty list is `{"groups": []}`. An unknown user is `404 not_found`. Use it on the user detail page, next to the role assignments, as "effective groups".

There is no way to add or remove a group on a user. Assigning or removing a role is the only way, and the list updates with it.

## Unchanged

- `GET /users/{id}/roles` and `PUT`/`DELETE /users/{id}/roles/{resource}/{role}` keep their shape and status codes.
- Authentication, scopes, CORS and error codes are as in `admin-api.md`.
- No edits to resources or groups through `admin:users` (`PUT /resources/{id}` stays `admin:config`, so a request with an `admin:users` token is `403 insufficient_scope`).

## UI suggestions

1. Role picker: after the user chooses a resource, list its roles, each with its scopes and groups from the resource response. No extra request is needed.
2. User detail: the role list as today, plus an "Effective groups" section from `GET /users/{id}/groups`.
3. Removing a role can remove groups. Say so in the confirmation ("also removes group `admin` on `forgejo-a`") by diffing against the resource's role definitions.
4. Tokens already issued are not changed. Groups reach an app at its next sign-in or token refresh (ID tokens last 10 minutes), so show that as a hint rather than promising an immediate effect.
