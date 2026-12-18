# Admin frontend: brief for the implementing agent

A separate web app (own repo, possibly own domain) for people to manage **users** and their **role assignments**. It is not part of this IdP (see "No admin UI in this app" in `AGENTS.md`). The IdP only serves the login page. This document says what the frontend may call and how to sign in. The exact request and response shapes are in [`admin-api.md`](admin-api.md), so read that first.

## Scope of the first version

Must have:

1. Sign in through the IdP (authorization code + PKCE, public client).
2. List users, view one user.
3. Create a user (`username`, `email`, `password`).
4. Delete a user (not possible for admins).
5. Reset a user's password.
6. Show a user's role assignments, and assign or remove a role (pick a resource, then one of its roles).
7. Browse resources, with their scopes and roles, read-only. This helps the picker show "this role grants these scopes".

Out of scope (the API does not allow it, so do not build it):

- Creating or editing clients and resources (Terraform does this, scope `admin:config`).
- Creating admins, or toggling `is_admin`. Admins are created only with the CLI `admin-user add`.
- Editing a user's email or username (no endpoint yet).
- Assigning the `admin:users` / `admin:config` scopes. They are not roles. `admin:users` comes from the user's `is_admin` flag and `admin:config` is only for machine clients.

## Authentication

The app is a **public client** registered by Terraform (not by the frontend). Ask the operator for these values:

| Value | Notes |
|---|---|
| Issuer URL | `KAPU_ISSUER`. Endpoints come from `<issuer>/.well-known/openid-configuration` |
| `client_id` | The app's client, registered with grant `authorization_code` (plus `refresh_token` if used) and scopes `openid admin:users` (plus `offline_access` for refresh tokens) |
| Redirect URI | Registered with exact match, e.g. `https://admin.example.com/callback`. No wildcards |
| Admin API base | `<issuer>/admin/api/v1`, or a separate origin if the IdP runs `KAPU_ADMIN_ADDR` |

Flow:

1. Fetch the discovery document and read `authorization_endpoint`, `token_endpoint` and `end_session_endpoint`.
2. Redirect to `/authorize` with `response_type=code`, `client_id`, `redirect_uri`, `scope=openid admin:users` (add `offline_access` if you want refresh tokens), `state`, `nonce`, `code_challenge` and `code_challenge_method=S256`. **S256 only. `plain` is rejected.**
3. On the callback, check `state`, then `POST` to the token endpoint with `grant_type=authorization_code`, `code`, `redirect_uri`, `client_id` and `code_verifier`. A public client has no secret. The browser may call the token endpoint directly, because CORS there is derived from the registered redirect URI origins.
4. Call the admin API with `Authorization: Bearer <access_token>`.
5. Refresh with `grant_type=refresh_token`. Refresh tokens rotate, so store the new one every time. Replaying an old one revokes the whole family.
6. Sign out: clear local tokens and redirect to `end_session_endpoint` with `id_token_hint`. `post_logout_redirect_uri` must be registered for the client (admin API, `post_logout_redirect_uris`), or omitted.

Things to know:

- Access tokens last **10 minutes**. Refresh before expiry, or on the first `401` with `error: invalid_token`, then retry once. If refresh fails, send the user to log in again.
- Only users marked admin get `admin:users`. A non-admin who signs in gets a token without it and every call returns `403 insufficient_scope`. Show "this account is not an administrator".
- Do not keep tokens in `localStorage` if you can avoid it (memory plus refresh, or a small backend-for-frontend). Never log tokens.
- A deleted admin or client gets `401` on the next call. Treat it as "log in again".

## API quick map (`admin:users` token)

| Screen / action | Call |
|---|---|
| User list | `GET /users` returns `{"users": [...]}`, with no paging (filter and sort in the client) |
| User detail | `GET /users/{id}` and `GET /users/{id}/roles` |
| Create user | `POST /users` returns `201` with the user and a `Location` header. `409` means the username or email is taken |
| Delete user | `DELETE /users/{id}` returns `204`, or `403 protected` for an admin |
| Reset password | `PUT /users/{id}/password` with `{"password": "..."}` returns `204`. It also logs the user out everywhere |
| Resource picker | `GET /resources` returns `{"resources": [...]}`. Each has `scopes` and `roles: [{name, scopes}]` |
| Assign role | `PUT /users/{id}/roles/{resource}/{role}` returns `204` (idempotent) |
| Remove role | `DELETE /users/{id}/roles/{resource}/{role}` returns `204`, or `404` if not assigned |

Notes for the UI:

- The `is_admin` field is shown on users. Hide or disable delete for admins.
- The built-in resource `admin` (`builtin: true`) is read-only and is the IdP's own API. Do not offer it in the assignment picker.
- A role's `scopes` are what the user's token gets after the next refresh or login. Say so in the UI: a role change is not instant for an already-issued token (up to 10 minutes, and refresh fails if the user no longer holds a granted scope).
- There is **no reverse lookup** ("who holds role X"). To build one, fetch every user's roles (`GET /users/{id}/roles`), which is fine for small installs. If you need it at scale, ask for a new endpoint instead of working around it.
- An admin can change their own roles. There is no self-change guard. Do not rely on one.
- Errors are always `{"error": "<code>", "message": "..."}`. Show `message` for `400` and `409`. For `500`, show a generic error, because details are only in the server log. Codes are listed in `admin-api.md`.
- Passwords: the server validates them (see the `400` message). Do not duplicate its rules in the UI beyond a "required" check, and show the server's message.
- Lists are never `null`. Timestamps are RFC 3339 UTC.

## CORS

The admin API answers preflights for the origins of registered redirect URIs and sends `Access-Control-Allow-Origin` only for the origin of the client the token was issued to. So the app must run on the origin of one of its registered redirect URIs. For local dev, ask the operator to register `http://localhost:<port>/callback` (http is allowed only for loopback).

## Suggested stack and structure

Keep it small, in the spirit of this project: a static SPA (for example Vite plus a light framework) with no backend of its own. Use a vetted OIDC client library for PKCE rather than hand-rolling it (for example `oidc-client-ts`). A thin typed API module should wrap `fetch`, attach the bearer token, handle the `401` refresh-and-retry once, and map the error shape.

Suggested screens: Users (list, create), User detail (roles, reset password, delete), Resources (read-only).

## Local development setup (operator side)

1. Run the IdP: `KAPU_ISSUER=http://localhost:8080 go run .`
2. Create the first admin where the DB lives: `go run . admin-user add` (the password is prompted).
3. Create the `terraform` client: `go run . client add --id terraform --scope admin:config`, then get a token with `client_credentials`.
4. Register the app's client through the admin API (`PUT /clients/{id}`), for example:

```json
{"name": "Admin app", "confidential": false,
 "scopes": ["openid", "admin:users", "offline_access"],
 "grant_types": ["authorization_code", "refresh_token"],
 "redirect_uris": ["http://localhost:5173/callback"],
 "post_logout_redirect_uris": ["http://localhost:5173/"]}
```

5. Create a test resource with roles (`PUT /resources/{id}`) so there is something to assign.

## Verify before relying on it

- The exact flag spellings of the CLI and the accepted `grant_types` values: check `go run . client add --help` and the `PUT /clients/{id}` validation. The JSON above is a sketch.
- Whether role assignment on the built-in `admin` resource is rejected. Treat it as unsupported and keep it out of the UI.
