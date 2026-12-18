# CHANGE1: admin API changes for the Terraform provider

**Status: planned, not implemented.** This is a delta to [`admin-api.md`](admin-api.md) for the Terraform provider (scope `admin:config`, `client_credentials`). Background and design are in [`CHANGE1-resource-groups-plan.md`](CHANGE1-resource-groups-plan.md).

## What changes

Terraform defines **groups** on a resource, and says which groups each role grants. Group definitions are part of the reproducible configuration, so they live here and not in the admin web app. Clients are unchanged: a client reaches groups by listing the `groups` scope plus a scope of the resource.

## `PUT /resources/{id}`

Two new body fields. Both are optional and default to `[]`.

```json
{"name": "Forgejo A",
 "audience": "https://git-a.example.com",
 "scopes": ["forgejo-a:login"],
 "groups": ["admin", "user"],
 "roles": [
   {"name": "admin",  "scopes": ["forgejo-a:login"], "groups": ["admin", "user"]},
   {"name": "member", "scopes": ["forgejo-a:login"], "groups": ["user"]}
 ]}
```

| Field | Rules |
|---|---|
| `groups` | Names, unique within the list. Same character rules as role names. May repeat across resources (unlike scopes). |
| `roles[].groups` | Each must be listed in the resource's `groups`, else `400 invalid_request`. |

**Replace semantics, as for scopes and roles.** The body is the whole desired state. Leaving `groups` out means "no groups", and removes the existing ones. Dropping a group removes it from the roles that listed it, and so from the users who held those roles. Because the body defines roles and groups together, there is no "group still in use" refusal (this differs from scopes, which a client may still list).

Other rules are unchanged: `201` on create, `200` on replace, `403 protected` for the built-in `admin` resource, `409` for an audience or scope name used elsewhere. A resource scope named `groups` is `400`, because `groups` is the standard OIDC scope.

### Responses

`GET /resources/{id}`, `GET /resources` and the `PUT` response return the same shape, with `groups` and `roles[].groups` always present as arrays.

```json
{"id": "forgejo-a", "name": "Forgejo A", "audience": "https://git-a.example.com", "builtin": false,
 "scopes": ["forgejo-a:login"], "groups": ["admin", "user"],
 "roles": [{"name": "admin", "scopes": ["forgejo-a:login"], "groups": ["admin", "user"]}],
 "created_at": "2026-12-18T10:00:00Z"}
```

Normalise on both sides: the server returns `groups` sorted, and the provider should compare as sets so ordering never produces a plan diff. The same holds for `roles`.

## Clients (no API change)

A Forgejo instance is an ordinary client. It needs `groups` and one scope of its resource, together with `openid`:

```json
{"name": "Forgejo A", "confidential": true,
 "scopes": ["openid", "profile", "email", "groups", "forgejo-a:login"],
 "grant_types": ["authorization_code"],
 "redirect_uris": ["https://git-a.example.com/user/oauth2/kapu/callback"]}
```

Forgejo then asks for `openid profile email groups forgejo-a:login` and maps the claim, e.g. admin group `admin`. Without the resource scope the `groups` claim is empty and omitted. Two Forgejo instances use two resources (`forgejo-a`, `forgejo-b`), each with its own `admin` group and its own scope.

## Provider changes

1. Add `groups` (set of strings) to the resource, and `groups` (set of strings) to each role block.
2. Validate client-side that every role group is in `groups`, to fail at plan time rather than at apply.
3. Send `groups` and `roles[].groups` on every PUT, including `[]`. Never omit them: omission clears groups.
4. Read them back on import and refresh, treating an absent field (older server) as an empty set.

## Rollout order

1. Deploy the server with migration `009` (additive, no data change).
2. Upgrade the provider. **Do not apply with an old provider after groups exist:** it sends no `groups` and would clear them.
3. Add `groups` to resources and roles, and `groups` to the clients' scopes.

A new provider against an old server fails with `400` (unknown field `groups`), so it cannot silently lose groups.

## Unchanged

Authentication, `admin:config` handling, client routes, the `403`/`409` rules, CORS and the error format are as in `admin-api.md`. `admin:users` routes are not available to Terraform.
