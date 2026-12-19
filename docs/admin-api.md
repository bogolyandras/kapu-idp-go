# Admin API

REST API under `/admin/api/v1`, served on the main listener or, with `KAPU_ADMIN_ADDR`, on its own. It is a resource server for this IdP's own access tokens (audience `<issuer>/admin/api`). Bodies are JSON (`Content-Type: application/json`, unknown fields are rejected). Responses are `Cache-Control: no-store`. Errors look like `{"error": "...", "message": "..."}`.

## Tokens

| Scope | For | How to get it |
|---|---|---|
| `admin:config` | automation (Terraform): clients and resources | `client_credentials` with a confidential client that has the scope (create it once with the CLI: `client add --id terraform --scope admin:config`) |
| `admin:users` | the admin web app: users, passwords, role assignments | authorization code + PKCE by a user marked admin, with a client that lists `admin:users` (the app's client, created through this API) |

```sh
curl -s -u terraform:SECRET -d grant_type=client_credentials https://id.example.com/token
curl -s -H "Authorization: Bearer $TOKEN" https://id.example.com/admin/api/v1/clients
```

Access tokens last 10 minutes. On each request the client (and, for `admin:users`, the user) must still exist, so deleting a client or an admin takes effect immediately. A missing or bad token is `401`, a valid token without the needed scope `403`.

## Routes

| Route | Scope | Notes |
|---|---|---|
| `GET /clients`, `GET /clients/{id}` | config | |
| `PUT /clients/{id}` | config | The `admin:config` scope cannot be given through the API (CLI only; a client that has it may be re-PUT). Create (`201`) or replace (`200`). Body: `name`, `confidential`, `scopes`, `grant_types`, `redirect_uris`, `post_logout_redirect_uris` (optional, where `/end_session` may redirect; same rules as redirect URIs), `signing_alg` (optional, `ES256` or `RS256`: which key signs this client's access and ID tokens; omitted or `null` = the server default `KAPU_SIGNING_ALG`, so a PUT without it resets the client to the default). A new confidential client's response includes `client_secret`, once. The type (confidential or public) cannot change. Same validation as the CLI |
| `DELETE /clients/{id}` | config | `204` |
| `POST /clients/{id}/secret` | config | New secret (shown once); the old one stops working. Confidential clients only |
| `GET /resources`, `GET /resources/{id}` | config or users | |
| `PUT /resources/{id}` | config | Create or replace. Body: `name`, `audience`, `scopes`, `groups` (optional names, unique per resource), `roles: [{name, scopes, groups}]`. A role may only grant groups the resource lists, and `groups` cannot be a resource scope. The body replaces everything, so leaving `groups` out clears them. Dropping a role removes it from its users; a scope that a client may still request cannot be removed. The built-in `admin` resource is read-only (`403`) |
| `DELETE /resources/{id}` | config | Refused while a client lists one of its scopes |
| `GET /users`, `GET /users/{id}` | users | Never includes password hashes |
| `POST /users` | users | Body: `username`, `email`, `password`. Always a regular user: there is no `is_admin` field and a request that sets it is `400`. Admins are created with the CLI |
| `DELETE /users/{id}` | users | Not for admins (`403`) |
| `PUT /users/{id}/password` | users | Body: `password`. Ends the user's sessions, pending auth codes and refresh tokens |
| `GET /users/{id}/roles` | users | |
| `GET /users/{id}/groups` | users | The user's effective groups through their roles, read-only |
| `PUT /users/{id}/roles/{resource}/{role}` | users | Idempotent, `204` |
| `DELETE /users/{id}/roles/{resource}/{role}` | users | `204`, or `404` if not assigned |

`PUT` is idempotent: the caller chooses the ID and sending the same body again changes nothing. Conflicts (an audience or scope name used by another resource) are `409`.

## Responses

Request bodies must be `application/json` (else `415`), at most 1 MiB, with no unknown fields. Do not send `id` in a body: it comes from the path. Lists are never `null` (an empty one is `[]`), and timestamps are RFC 3339 in UTC.

**Client** (`GET /clients/{id}`, `PUT /clients/{id}`, and the items of `GET /clients`, which is `{"clients": [...]}`):

```json
{"id": "orders-svc", "name": "Orders service", "confidential": true,
 "scopes": ["billing:read"], "grant_types": ["client_credentials"],
 "redirect_uris": [], "post_logout_redirect_uris": [], "signing_alg": null,
 "created_at": "2026-12-17T10:00:00Z"}
```

`name` defaults to the ID, and `grant_types` to a value derived from the scopes, so a PUT that leaves them out returns the defaults. Only the `201` response of a new confidential client also has `"client_secret"`. `POST /clients/{id}/secret` answers `200 {"client_secret": "..."}`. The secret is never returned again.

**Resource** (`GET /resources/{id}`, `PUT /resources/{id}`, and the items of `GET /resources`, which is `{"resources": [...]}`):

```json
{"id": "billing", "name": "billing", "audience": "https://billing.example.com", "builtin": false,
 "scopes": ["billing:read", "billing:write"], "groups": ["admin", "user"],
 "roles": [{"name": "viewer", "scopes": ["billing:read"], "groups": ["user"]}],
 "created_at": "2026-12-17T10:00:00Z"}
```

As for clients, `name` defaults to the ID when a PUT leaves it out.

**User** (`GET /users/{id}`, `POST /users` with `201` and a `Location` header, and the items of `GET /users`, which is `{"users": [...]}`):

```json
{"id": "…", "username": "bob", "email": "bob@example.com", "is_admin": false, "created_at": "2026-12-17T10:00:00Z"}
```

**Role assignments** (`GET /users/{id}/roles`): `{"roles": [{"resource": "billing", "role": "viewer"}]}`.

**Groups** (`GET /users/{id}/groups`): `{"groups": [{"resource": "billing", "group": "admin"}]}`, sorted by resource and group.

`DELETE`, `PUT /users/{id}/password` and the role `PUT`/`DELETE` answer `204` with no body.

**Errors** are `{"error": "<code>", "message": "..."}`:

| Status | `error` | When |
|---|---|---|
| 400 | `invalid_request` | validation failed, malformed JSON, unknown field |
| 401 | `unauthorized` | no bearer token |
| 401 | `invalid_token` | the token is invalid, expired, or its client or user is gone |
| 403 | `insufficient_scope` | a valid token without the scope the route needs |
| 403 | `protected` | the built-in resource, or an admin user |
| 404 | `not_found` | |
| 409 | `conflict` | an ID, audience or scope name is already used |
| 415 | `invalid_request` | the content type is not `application/json` |
| 500 | `server_error` | generic; details are only in the server log |

The `401` and `403` token errors also carry a `WWW-Authenticate` header.

## CORS

The admin app may run on another origin. `OPTIONS` preflights are answered for the origin of any registered redirect URI, and a response carries `Access-Control-Allow-Origin` only for the origins of the redirect URIs of the client the token was issued to. Never `*`.
