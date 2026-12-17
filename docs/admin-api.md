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
| `PUT /clients/{id}` | config | The `admin:config` scope cannot be given through the API (CLI only; a client that has it may be re-PUT). Create (`201`) or replace (`200`). Body: `name`, `confidential`, `scopes`, `grant_types`, `redirect_uris`, `post_logout_redirect_uris` (optional, where `/end_session` may redirect; same rules as redirect URIs). A new confidential client's response includes `client_secret`, once. The type (confidential or public) cannot change. Same validation as the CLI |
| `DELETE /clients/{id}` | config | `204` |
| `POST /clients/{id}/secret` | config | New secret (shown once); the old one stops working. Confidential clients only |
| `GET /resources`, `GET /resources/{id}` | config or users | |
| `PUT /resources/{id}` | config | Create or replace. Body: `name`, `audience`, `scopes`, `roles: [{name, scopes}]`. Dropping a role removes it from its users; a scope that a client may still request cannot be removed. The built-in `admin` resource is read-only (`403`) |
| `DELETE /resources/{id}` | config | Refused while a client lists one of its scopes |
| `GET /users`, `GET /users/{id}` | users | Never includes password hashes |
| `POST /users` | users | Body: `username`, `email`, `password`. Always a regular user: there is no `is_admin` field and a request that sets it is `400`. Admins are created with the CLI |
| `DELETE /users/{id}` | users | Not for admins (`403`) |
| `PUT /users/{id}/password` | users | Body: `password`. Ends the user's sessions, pending auth codes and refresh tokens |
| `GET /users/{id}/roles` | users | |
| `PUT /users/{id}/roles/{resource}/{role}` | users | Idempotent, `204` |
| `DELETE /users/{id}/roles/{resource}/{role}` | users | `204`, or `404` if not assigned |

`PUT` is idempotent: the caller chooses the ID and sending the same body again changes nothing. Conflicts (an audience or scope name used by another resource) are `409`.

## CORS

The admin app may run on another origin. `OPTIONS` preflights are answered for the origin of any registered redirect URI, and a response carries `Access-Control-Allow-Origin` only for the origins of the redirect URIs of the client the token was issued to. Never `*`.
