# AGENTS.md

Project: `kapu-idp-go`, a minimal OpenID Connect / OAuth 2.0 identity provider in Go (similar to Rauthy or Keycloak, but small).

- Keep it minimal: prefer the standard library, add dependencies only when clearly needed.
- Security first: no hand-rolled crypto, hash passwords with argon2id or bcrypt, validate all redirect URIs strictly.
- Run: `go run .` (listens on `:8080`). Check: `go vet ./... && go test ./...`.
- Update `README.md` when behaviour or setup changes.

## Tooling (agents)

When the GoLand MCP tools (`mcp__goland__*`) are available (load their schemas with ToolSearch), prefer them over shell text editing:

- **Renames and signature changes:** use `rename_refactoring` (try `preview=true` first), not `sed`. A `sed` rewrite of `service.New(...)` call sites missed `return New(st), st` and only `go vet` caught it. For other mechanical changes, find every use first (`search_symbol`, or the `LSP` tool's `findReferences`) and edit each one with the Edit tool.
- **After editing:** `get_file_problems` (IDE inspections, more reliable than the stale diagnostics the harness sometimes shows), `reformat_file` with `optimizeImports: true` instead of `gofmt -w`.
- **Limits:** `build_project` reports "limited build diagnostics" for this project, so a success there is not proof. Always finish with `go vet ./... && go test ./...`.
- **The `LSP` tool is read-only** (definitions, references, hover, call hierarchy); it cannot edit.
- Windows without Python: do not script edits in Python; use the Edit tool.

## Layout

```
main.go                      wiring only: config -> store -> HTTP server, graceful shutdown
internal/config              env-var configuration (KAPU_ADDR, KAPU_ISSUER, KAPU_DB_PATH)
internal/service             business rules shared by CLI, web and the admin API (validation, auth)
internal/cli                 admin subcommands (admin-user, client)
internal/crypto              argon2id password hashing, random tokens, SHA-256 token hashing
internal/store               SQLite persistence; embedded SQL migrations in internal/store/migrations
internal/web                 HTTP handlers (login, OAuth/OIDC endpoints)
internal/admin               admin REST API (/admin/api/v1), a resource server for admin:config / admin:users tokens
```

## Conventions

- SQLite via `modernc.org/sqlite` (pure Go, so `CGO_ENABLED=0` builds and the distroless image keep working). Do not switch to a cgo driver.
- Migrations are `internal/store/migrations/NNN_name.sql`, applied in order at startup and recorded in `schema_migrations`. Never edit an applied migration; add a new one.
- Secrets at rest: passwords use argon2id (`crypto.HashPassword`). Session IDs, auth codes, refresh tokens and client secrets are random and stored only as `crypto.HashToken` hashes.
- Timestamps are stored as Unix seconds (UTC). IDs and tokens come from `crypto.RandomToken` (`crypto/rand`).
- Access and ID tokens are signed JWTs using a vetted library (not hand-rolled); refresh tokens and auth codes are opaque.
- Tests sit next to the code; use `store.Open(ctx, ":memory:")` for store-dependent tests.

## Design decisions

- **Single realm per instance.** One issuer (`KAPU_ISSUER`), one database, one user directory, one set of signing keys. Any number of apps/domains is supported as separate `clients` with their own exact-match redirect URIs. Separate user pools = run separate instances. Realms (a `realm_id` on users/clients/sessions/keys and an issuer like `/realms/<name>`) are deliberately not built; revisit before the admin API is public, because adding them later breaks the API.
- **Terraform-style administration.** It needs a REST admin API with idempotent, caller-chosen IDs (`PUT /admin/api/v1/clients/{id}`). To support that, business rules (redirect URI validation, scope checks, ID format) live in a service layer between the store and its callers, so the CLI, the admin API and any future UI share one implementation.
- **No admin UI in this app.** The IdP serves only the login page (plus consent). Administration happens in a separate web app, possibly on another domain, that signs in through this IdP like any other client (authorization code + PKCE, public client) and calls the admin API with the resulting access token. The IdP's own session cookie exists only so `/authorize` can tell whether the browser is already signed in (SSO, `prompt=none`, `max_age`). It grants nothing on the admin API.
- **Two admin tiers, distinguished by scope on the access token.**
  - `admin:config` is for automation (Terraform): create, update and delete clients, resources and the scopes/roles they define. It is obtained with the `client_credentials` grant by a confidential client, so there is no user. It is never issued to public clients.
  - `admin:users` is for people using the admin app: manage users, reset passwords, assign users to resources and roles. It cannot create clients or resources, so everything that must be reproducible lives in Terraform. It is issued only to a user marked admin, and only to a client allowed to request it (the admin app, registered by Terraform).
- **No long-lived admin keys.** Automation uses short-lived JWTs from `client_credentials`. The only credentials created out of band are the first admin user and the `terraform` client (CLI, where the DB lives); Terraform creates everything else, including the admin app's client. Client secrets are generated by the server and shown once.
- **Resources.** A resource is an API that tokens are issued for (the `aud` claim), with its own scopes and roles. User-to-resource assignments decide which scopes a user's token gets. The admin API is itself the first resource.

## Current state (OAuth 2.0 / OIDC)

All planned phases are built. Profile: authorization code + PKCE (S256 only); `client_credentials` for machine clients; refresh tokens; no implicit or password grants.

### Users, login and CLI

- `service.CreateUser(ctx, params)` has an `IsAdmin` param. The admin API has no `is_admin` field and rejects requests that set it, so admins are only created with `admin-user add`.
- No bootstrap admin and no `KAPU_ADMIN_*` env vars: the first admin is created with `admin-user add` where the DB lives.
- `/login` and `/logout`, sessions, CSRF, login rate limiting.
- The CLI is the same binary and opens the SQLite file directly, so it must run where the DB is (e.g. `docker exec`):
  - `admin-user add` always creates an admin (no `--admin` flag); the password is prompted, never an argument. `list` and `delete` are not built.
  - `client add|list|delete` (caller-chosen ID, redirect URIs, scopes, public or confidential) bootstraps the `terraform` client (confidential, scope `admin:config`). It stays as a bootstrap/recovery tool and warns on stderr when the client is anything but `admin:config` only, because hand-made clients are not in Terraform state.
  - `key rotate` rotates the signing key.
- Admin keys were built and then removed (migrations 002 and 003) in favour of `client_credentials`.

### Endpoints

- `/authorize`: exact redirect URI match, PKCE, login/consent, single-use auth codes (~60s). Redirects to `/login?next=...` when there is no session.
- `/token`: `authorization_code`, `refresh_token` and `client_credentials` (confidential clients only, no refresh token, no ID token; it issues `admin:config` and the resource scopes the client lists, one resource per token, no `sub`, so service-to-service calls need no user). Clients have an allowed-grants setting (migration 004). Client secrets are compared as constant-time SHA-256 hashes.
  - Refresh tokens are issued only with the grant and `offline_access`; sliding 30-day lifetime. Replaying a code revokes the tokens it produced; replaying a rotated refresh token revokes the family. Refresh also revokes the family when the user no longer holds a granted scope or the client no longer lists it.
  - CORS on `/token` is derived from registered redirect URI origins (no `allowed_origins` column). Revisit if a client needs an origin that is not a redirect URI.
- Discovery, `/jwks`, `/userinfo`, ID tokens.
- `/revoke` (`service.RevokeToken`: refresh tokens only; access tokens are stateless and expire; always answers 200) and `/introspect` (`service.Introspect`: confidential clients only, refresh tokens only for their own client, `{"active":false}` otherwise).
- `/end_session` (GET or POST, `web/endsession.go`): validates, asks for confirmation when there is a session, and the confirming POST (CSRF) ends it. `post_logout_redirect_uri` must match a row of `client_post_logout_uris` (migration 008) exactly, set via the admin API only. `service.VerifyIDTokenHint` allows expired tokens, `typ` must be `JWT`. The old `POST /logout` stays for the IdP's own home page.
- `web/token.go` `clientRequest` is the shared parse-and-authenticate step of `/token`, `/revoke` and `/introspect`.

### Tokens and keys

- Access tokens are signed JWTs (`typ: at+jwt`) with `iss`, `aud`, `scope`, `client_id`, `sub` (user tokens only) and a 10 minute lifetime.
- ES256 and RS256 via `golang-jwt/jwt/v5`, at most one active key per algorithm (unique index, migration 010). Keys are generated on first use (`internal/service/keys.go`, race-safe with `InsertSigningKeyIfNoActive(alg)`) and at startup (`EnsureKeys`: every supported algorithm), stored as unencrypted PKCS#8 DER; RSA keys are 3072 bits. `/jwks` publishes every row of `signing_keys`. A client's `signing_alg` (NULL = `KAPU_SIGNING_ALG`, default ES256) decides which active key signs its access and ID tokens (`service.clientAlg`). Verification picks the key by `kid` and requires the header `alg` to equal that key's algorithm (`service.keyFunc`), which blocks algorithm confusion; an unknown `kid` triggers one reload.
- Rotation: `service.RotateSigningKey(ctx, alg)` rotates one algorithm (`key rotate [--alg]`; migration 007 adds `retired_at`). The keyring reloads at most a minute after a rotation by another process.
- `Maintain` runs hourly from `main.go`. It deletes expired sessions, codes and refresh tokens (an unexpired rotated or revoked refresh token stays, it is what detects reuse) and keys retired for more than `AccessTokenTTL` + 1 hour.
- A defaulted `KAPU_ISSUER` logs a warning (it stays optional for local dev). The built-in admin resource's audience is re-synced at startup.

### Resources and roles

- Tables for resources, their scopes and roles, and user assignments (migrations 005/006); the built-in `admin` resource is seeded at startup.
- **Scope names are globally unique** (unique index), so the scopes in a token determine its single resource. There is no RFC 8707 `resource` parameter and no `roles` claim.
- **Groups belong to a resource**, like scopes (migration 009: `resource_groups`, `role_groups`). A role lists the scopes and groups it grants; names are unique per resource only. The `groups` claim (ID token and `/userinfo`) is released only with the `openid` and `groups` scopes plus a scope of one non-admin resource, and holds the groups of the user's roles on that resource (`service.userGroups`). It is computed at issue time and never in `client_credentials` tokens. `GET /users/{id}/groups` (`admin:users`) shows a user's effective groups. `PUT /resources/{id}` replaces groups together with roles, so a body without `groups` clears them.
- `aud` is derived in `service/scopes.go`: the resource audience, plus the issuer when `openid` is present; admin scopes use `<issuer>/admin/api`. `/userinfo` verifies with the issuer as audience; resource servers use `VerifyAccessTokenFor`.
- Users only get resource scopes their roles grant. `admin:config` is never issued to users.

### Admin API

- `/admin/api/v1/...` (optionally on its own `KAPU_ADMIN_ADDR`), package `internal/admin`, docs in `docs/admin-api.md`. It is a resource server for the IdP's own access tokens and checks `admin:config` or `admin:users` per route. PUTs are idempotent with caller-chosen IDs. The Terraform provider and the admin web app live in separate repos.
- `service.AuthenticateAdmin` verifies the token (audience `<issuer>/admin/api`) and re-checks that the client still exists and lists the scope, that `admin:config` has no `sub`, and that an `admin:users` subject is still an admin.
- Resources and their roles are readable with either scope; clients only with `admin:config`; users only with `admin:users`.
- `PutClient`/`PutResource` in `service/admin.go` are the PUT use cases. `PutClient` never gives a client `admin:config` it lacks (only the CLI can), so the API cannot create admins. The client type is immutable; the built-in resource is read-only; a resource scope cannot be removed, nor its resource deleted, while a client lists it (it would degrade to a plain OIDC scope). Password reset ends the user's sessions, codes and refresh tokens. Admin users cannot be deleted via the API.

### Rate limiting

Only the login failure limiter lives in the app (it needs the username, which a proxy cannot see). Generic request-rate limiting was built and removed on purpose: it belongs in the reverse proxy (real client IPs, burst handling, drops floods early); the README has an nginx example.

`KAPU_TRUSTED_PROXIES` (`config.TrustedProxies`, `web.WithTrustedProxies`, `Server.clientIP` in `web/login.go`) makes the login limiter see real client IPs: `X-Forwarded-For` is read only when the TCP peer is a listed proxy, from the right, skipping listed proxies; a missing or malformed header falls back to the peer. Matches-everything ranges are refused. `docs/nginx.md` has the recommended nginx config (written but not run against a real nginx).

### Known gaps

- Machine clients get resource scopes by listing them (no roles for clients), so every client with a scope gets all of it. Finer rules such as "service A only for tenant X" would need client roles or claims. A deleted client or a removed scope keeps working until its token expires (10 minutes) at resource servers other than the admin API.
- Admin API: no user edits (email, rename), no paging of lists, no key rotation endpoint.
- Signing keys are not encrypted at rest.
- `admin-user list|delete` are not built.
- Realms are deliberately not built (see Design decisions); revisit before the admin API is public.

Security checklist for every change: validate redirect URIs by exact match, never log secrets/codes/tokens, `Cache-Control: no-store` on token responses, `HttpOnly`/`Secure`/`SameSite=Lax` cookies, rate-limit login, generic auth errors.
