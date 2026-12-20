# Planned: authorization server for MCP servers

**Status: planned, not implemented.** Nothing here works against the current server. This is the design to build from.

## Goal

Let Kapu act as the authorization server for [MCP](https://modelcontextprotocol.io/specification/draft/basic/authorization) servers. An MCP server is an OAuth 2.1 resource server. An MCP client (Claude, Cursor, a CLI) obtains a token from Kapu with authorization code + PKCE and sends it to the MCP server, which verifies it.

```
MCP client ── 1. call MCP server ───────────────► MCP server
           ◄─ 401 WWW-Authenticate: Bearer resource_metadata=... ─┘
           ── 2. GET /.well-known/oauth-protected-resource ─► MCP server  (names Kapu as issuer)
           ── 3. GET /.well-known/oauth-authorization-server ► Kapu
           ── 4. /authorize?...&resource=<mcp url> (PKCE S256) ► Kapu  (login, consent)
           ── 5. /token ──────────────────────────────────────► Kapu  (access token, aud = MCP server)
           ── 6. call MCP server with Bearer token ───────────► MCP server (verifies JWT via /jwks)
```

Steps 1 and 2 are the MCP server's job. Kapu provides steps 3 to 5.

## Decision: pre-registered clients only (for now)

Clients are registered by an admin or by Terraform through the existing admin API, with exact redirect URIs. There is **no** dynamic client registration and **no** client ID metadata document in this phase.

- It keeps the rule that everything reproducible lives in Terraform, and it adds no unauthenticated endpoint that creates state.
- The cost: only MCP clients that accept a manually entered client ID work. Clients that insist on DCR or CIMD will not. Document this in the README.
- Option 2 (client ID metadata documents) may come later, see [Later: client ID metadata documents](#later-client-id-metadata-documents). Nothing below should make it harder.

## What exists already

PKCE S256, exact redirect matching, signed `at+jwt` access tokens with `iss`/`aud`/`scope`/`client_id`, JWKS, refresh tokens with reuse detection, resources with their own scopes and roles, consent, `service.VerifyAccessTokenFor` for resource servers.

## Changes

### 1. `/.well-known/oauth-authorization-server` (RFC 8414)

- Serve the same document as `/.well-known/openid-configuration` on a second route (`web.go:58`, handler in `web/oidc.go`). Share one handler so they cannot drift.
- Do not advertise a `registration_endpoint` (there is no DCR in this phase).
- `token_endpoint_auth_methods_supported` must include `none` (public clients). Check the existing list.
- Issuer has a path? Kapu's issuer is whatever `KAPU_ISSUER` is. If it has a path component, RFC 8414 puts the path after `/.well-known/oauth-authorization-server`. Support both forms, or document that the issuer must have no path.
- CORS: MCP clients running in a browser fetch this. Allow `GET` from any origin on this document (it is public, no credentials).

Tests: both well-known URLs return identical JSON; `code_challenge_methods_supported` is `["S256"]`.

### 2. `resource` parameter (RFC 8707)

Today `aud` is derived from scopes (`service/scopes.go`, `tokenAudience`), and a token belongs to at most one resource. MCP clients send `resource=<canonical MCP server URL>` on both `/authorize` and `/token`. Keep the scope-derived model, and make `resource` a **check and a selector**, not a second source of truth.

- Each resource already has an audience (`resources` table). The MCP server's resource uses its canonical URL as audience (for example `https://mcp.example.com/mcp`). No migration is expected; confirm that the audience column accepts a URL with a path, and that `validateAudience` (`service/resources.go:132`) allows it (https, no fragment, not the issuer).
- `/authorize`: if `resource` is present, it must equal the audience of a registered resource, otherwise `invalid_target` (redirected to the client, per RFC 8707). Store it with the auth code.
- `/token` (code exchange): if `resource` is present it must match the one stored with the code, otherwise `invalid_target`. A `resource` on `/token` but not on `/authorize` is accepted only if it matches the audience of the code's scopes.
- Refresh: a `resource` may only narrow, never change, the original audience.
- Scopes missing from the request: if `resource` is given and the client requested no scope of that resource, grant the client's allowed scopes of that resource that the user holds. This is what MCP clients expect, since they often send no `scope` at all. Never widen beyond what the client lists and the user's roles grant.
- If `resource` and the requested scopes name different resources, fail with `invalid_target`. The one-resource-per-token rule is unchanged.
- Multiple `resource` values: reject (`invalid_target`). One resource per token.
- Match by exact string after the canonical form in the spec (lowercase scheme and host, no fragment). Do not do prefix matching.
- Admin resource: `resource=<issuer>/admin/api` stays valid and behaves as today. `admin:config` is still never issued to users.
- `client_credentials`: accept the same parameter with the same checks.

Needs a small migration if the resource is stored with the auth code (a nullable `resource` column on the codes table; check how codes are stored). Never edit an applied migration; add a new one.

Tests: matching and mismatching resource on both endpoints; unknown resource; two resources; resource-only request (no scope) gets the user's scopes; `aud` equals the resource; replayed code still revokes.

### 3. Loopback redirect URIs for native clients (RFC 8252 §7.3)

Native MCP clients use `http://127.0.0.1:<random port>/callback`. Exact matching rejects them since the port changes.

- Registered redirect URIs of the form `http://127.0.0.1/path` or `http://[::1]/path` (loopback IP literal, **no port**) match any port at request time. Scheme, host and path still match exactly.
- `localhost` is not covered (the RFC advises against it). A registered URI that includes a port stays an exact match.
- Applies only to public clients. A confidential client with a portless loopback URI is rejected at registration.
- Do the match in one function used by `/authorize` and by the `/token` check of `redirect_uri` (it must equal the one sent to `/authorize`). Do not loosen `validateRedirectURI` for anything else.
- Document that this is an opt-in per registered URI, not a default.

Tests: port varies and matches; different path, scheme or host does not; `localhost` with a different port does not; confidential client rejected.

### 4. Make registration practical for MCP clients

Admin API only, no new endpoints. Verify that `PutClient` and `PutResource` accept what an MCP setup needs, and fix gaps:

- a resource whose audience is an MCP server URL, with scopes like `mcp:tools` and roles granting them;
- a public client (`token_endpoint_auth_method: none`) with the portless loopback URIs and `offline_access` allowed;
- `docs/integration.md`: a short "MCP server" section with a Terraform-style example (resource, scope, role, client) and the values to enter in the MCP client (client ID, scopes).

### 5. What the MCP server needs from Kapu (docs only)

- Verify the JWT with `/jwks` (or a library such as the MCP SDK's token verifier), check `iss`, `exp`, `typ: at+jwt`, and that `aud` equals its own canonical URL.
- Serve `/.well-known/oauth-protected-resource` (RFC 9728) with `authorization_servers: ["<KAPU_ISSUER>"]`, and return `WWW-Authenticate: Bearer resource_metadata="..."` on `401`.
- Never pass the received token to another API.

This is documentation in `docs/integration.md`. Kapu serves no protected resource metadata for third-party servers.

## Out of scope

- Dynamic client registration (`/register`).
- Client ID metadata documents (see below).
- Protected resource metadata and `WWW-Authenticate` on the admin API. Add only if the admin API is ever used as an MCP server.
- Token exchange, DPoP, step-up authorization.
- Realms.

## Later: client ID metadata documents

If clients without a manual client ID field matter, add CIMD (the `client_id` is an HTTPS URL pointing at a JSON document). It fits the design above:

- Advertise `client_id_metadata_document_supported: true` in the discovery document.
- Treat a `client_id` that is an `https://` URL as a *virtual public client*: fetch the document, require `client_id` in it to equal the URL, take `client_name` and `redirect_uris` from it, and never store a secret. Redirect matching stays exact (plus the loopback rule from step 3).
- Needs: an SSRF-safe fetcher (public addresses only, no redirects to private ranges, size and time limits, no cookies), a cache with a short TTL, an optional allow-list of hosts in config, and a consent screen that shows the URL's host next to the client name so a spoofed name is visible.
- Virtual clients can only ever get scopes of non-admin resources, and never `admin:*`.
- Public clients must keep going through the existing code path, so the checks written for steps 1 to 3 apply unchanged.

## Order of work

1. Step 1 (alias, small).
2. Step 3 (loopback, isolated, testable alone).
3. Step 2 (`resource`, the largest, touches `/authorize`, `/token`, a migration).
4. Steps 4 and 5 (docs and Admin API check).
5. Update `README.md` (new endpoint, `resource` parameter, limits) and the "Current state" section of `AGENTS.md` (the "no RFC 8707 `resource` parameter" line becomes stale).

Finish with `go vet ./... && go test ./...`.

## Security checklist for this change

- `resource` and loopback matching are exact, never prefix or wildcard.
- A token never gets an audience the user and client did not both qualify for.
- No new unauthenticated endpoint that writes state.
- Errors stay generic; no codes, tokens or secrets in logs.
- `Cache-Control: no-store` on token responses, unchanged.
