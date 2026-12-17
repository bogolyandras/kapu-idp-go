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
internal/service             business rules shared by CLI, web and the future admin API (validation, auth)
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
- Access and ID tokens will be signed JWTs using a vetted library (not hand-rolled); refresh tokens and auth codes are opaque.
- Tests sit next to the code; use `store.Open(ctx, ":memory:")` for store-dependent tests.

## Design decisions

- **Single realm per instance.** One issuer (`KAPU_ISSUER`), one database, one user directory, one set of signing keys. Any number of apps/domains is supported as separate `clients` with their own exact-match redirect URIs. Separate user pools = run separate instances. Realms (a `realm_id` on users/clients/sessions/keys and an issuer like `/realms/<name>`) are deliberately not built; revisit before the admin API is public, because adding them later breaks the API.
- **Terraform-style administration is a goal.** It needs a REST admin API with idempotent, caller-chosen IDs (`PUT /admin/api/v1/clients/{id}`). To support that, business rules (redirect URI validation, scope checks, ID format) live in a service layer between the store and its callers, so the CLI, the admin API and any future UI share one implementation.
- **No admin UI in this app.** The IdP serves only the login page (plus consent, later). Administration happens in a separate web app, possibly on another domain, that signs in through this IdP like any other client (authorization code + PKCE, public client) and calls the admin API with the resulting access token. The IdP's own session cookie exists only so `/authorize` can tell whether the browser is already signed in (SSO, `prompt=none`, `max_age`). It grants nothing on the admin API.
- **Two admin tiers, distinguished by scope on the access token.**
  - `admin:config` is for automation (Terraform): create, update and delete clients, resources and the scopes/roles they define. It is obtained with the `client_credentials` grant by a confidential client, so there is no user. It is never issued to public clients.
  - `admin:users` is for people using the admin app: manage users, reset passwords, assign users to resources and roles. It cannot create clients or resources, so everything that must be reproducible lives in Terraform. It is issued only to a user marked admin, and only to a client allowed to request it (the admin app, registered by Terraform).
- **No long-lived admin keys.** Automation uses short-lived JWTs from `client_credentials`. The only credentials created out of band are the first admin user and the `terraform` client (CLI, where the DB lives); Terraform creates everything else, including the admin app's client. Client secrets are generated by the server and shown once.
- **Resources.** A resource is an API that tokens are issued for (the `aud` claim), with its own scopes and roles. User-to-resource assignments decide which scopes a user's token gets. The admin API is itself the first resource.

## Roadmap (OAuth 2.0 / OIDC)

Profile: authorization code + PKCE (S256 only); `client_credentials` for machine clients; no implicit or password grants.

1. **Foundations (done)**: config, package layout, SQLite store + migrations (all tables), argon2id, token helpers, user CRUD, tests.
2. **Users, login and CLI (done)**:
   - Service layer (validation shared by CLI, web and the admin API). A single `CreateUser(ctx, params)` with an `IsAdmin` param; the only caller until the admin API is `admin-user add`, which always sets it. The admin API has no `is_admin` field and rejects requests that set it.
   - No bootstrap admin and no `KAPU_ADMIN_*` env vars: the first admin is created with `admin-user add` where the DB lives. Regular (non-admin) users are out of scope until the admin API, so only admins can log in until then.
   - `/login` and `/logout`, sessions, CSRF, login rate limiting.
   - CLI subcommands (same binary, opens the SQLite file directly, so it must run where the DB is, e.g. `docker exec`):
     - `admin-user add` (always creates an admin, no `--admin` flag; password prompted, not passed as an argument). Open: whether to add `list` and `delete` (not built).
     - `client add|list|delete` (client ID chosen by the caller, redirect URIs, scopes, public or confidential). Used to bootstrap the `terraform` client (confidential, scope `admin:config`). Open: it can create any client, though Terraform is meant to own them (hand-made clients are not in Terraform state and could clash with later ones). Kept for now as a dev/recovery escape hatch; revisit in phase 7: leave it, restrict it to the bootstrap client, or warn on anything else.
   - Admin keys were built and then removed (migrations 002 and 003) in favour of `client_credentials`.
3. **Authorization endpoint (done)** (`/authorize`): exact redirect URI match, PKCE, login/consent, auth codes (single-use, ~60s). Redirects to `/login?next=...` when there is no session.
4. **Token endpoint (done)** (`/token`): `authorization_code`, `refresh_token` (rotation and reuse detection) and `client_credentials` (confidential clients only, no refresh token, no ID token). Clients have an allowed-grants setting (migration 004).
   - Refresh tokens are issued only with the grant and `offline_access`; sliding 30-day lifetime; replaying a code or a rotated token revokes the dependent tokens / the family. Client secrets are compared as constant-time SHA-256 hashes.
   - CORS on `/token` is derived from registered redirect URI origins (no separate `allowed_origins` column). Revisit if a client needs an origin that is not a redirect URI.
5. **OIDC surface (done)**: discovery, JWKS, `/userinfo`, ID tokens. Access tokens are signed JWTs (`typ: at+jwt`) with `iss`, `aud`, `scope`, `client_id`, `sub` (user tokens only) and a 10 minute lifetime.
   - ES256 via `golang-jwt/jwt/v5`. The key is generated on first use (`internal/service/keys.go`, race-safe with `InsertSigningKeyIfNoActive`) and stored as PKCS#8 DER, unencrypted. `/jwks` publishes every row of `signing_keys`; signing uses the newest active one. Verification accepts ES256 only and an unknown `kid` triggers one reload, which is what phase 8 rotation relies on.
   - `aud` is derived from resources since phase 6 (see there). `/userinfo` verifies with the issuer as audience, which tokens carrying `openid` always include.
   - `service.New(st, issuer)` now takes the issuer.
6. **Resources and roles** (done; managed through the admin API since phase 7): tables for resources, their scopes and roles, and user assignments; token scopes and `aud` are derived from them. Admin scopes are mapped onto the built-in admin resource.
   - Built in 6a-6c: migrations 005/006, store and service layers, built-in `admin` resource seeded at startup. **Scope names are globally unique** (unique index), so the scopes in a token determine its single resource; there is no RFC 8707 `resource` parameter and no `roles` claim. `aud` is derived in `service/scopes.go` (resource audience, plus the issuer when `openid` is present; admin scopes use `<issuer>/admin/api`). `/userinfo` verifies with the issuer as audience, resource servers use `VerifyAccessTokenFor`. Users only get resource scopes their roles grant; `admin:config` is never issued to users; refresh revokes the family when the user no longer holds a scope.
   - Not done: `client_credentials` still only issues `admin:config` (no machine access to other resources); roles can only be assigned to users, not clients.
7. **Admin API (done)**: `/admin/api/v1/...` (optionally on its own `KAPU_ADMIN_ADDR`), a resource server that validates the IdP's own access tokens and checks `admin:config` or `admin:users` per route. Idempotent PUTs with caller-chosen IDs. The Terraform provider and the admin web app live in separate repos.
   - Package `internal/admin`; docs in `docs/admin-api.md`. `service.AuthenticateAdmin` verifies the token (audience `<issuer>/admin/api`) and re-checks that the client still exists and lists the scope, that `admin:config` has no `sub`, and that an `admin:users` subject is still an admin. Resources and their roles are readable with either scope; clients only with `admin:config`; users only with `admin:users`.
   - `PutClient`/`PutResource` in `service/admin.go` are the PUT use cases (client type is immutable; the built-in resource is read-only; a resource scope cannot be removed or its resource deleted while a client lists it, otherwise it would degrade to a plain OIDC scope). Password reset ends the user's sessions, codes and refresh tokens. Admin users cannot be deleted via the API.
   - `client add` stays as a bootstrap/recovery tool and warns on stderr when the client is anything but `admin:config` only.
   - Still open: `client_credentials` only issues `admin:config`, so machine clients cannot get tokens for other resources; no update of users (email, rename) and no paging of lists.
8. **Hardening (done)**: `/revoke`, `/introspect`, RP-initiated logout, key rotation, expired-row cleanup; rate limiting stays login-only (see below).
   - Refresh now also revokes the family when the client no longer lists a granted scope. The built-in admin resource's audience is re-synced at startup, and a defaulted `KAPU_ISSUER` logs a warning (it stays optional for local dev).
   - `service/revoke.go`: `RevokeToken` (refresh tokens only; access tokens are stateless and expire, and the endpoint always answers 200), `Introspect` (confidential clients only, refresh tokens only for their own client, `{"active":false}` otherwise), `VerifyIDTokenHint` (expired allowed, `typ` must be `JWT`). `web/token.go` `clientRequest` is the shared parse-and-authenticate step of `/token`, `/revoke` and `/introspect`.
   - Logout is `/end_session` (GET or POST, `web/endsession.go`): validates, asks for confirmation when there is a session, and the confirming POST (CSRF) ends it. `post_logout_redirect_uri` must match a row of `client_post_logout_uris` (migration 008) exactly, set via the admin API only (no CLI flag). The old `POST /logout` stays for the IdP's own home page.
   - Key rotation: `key rotate` in the CLI (`service.RotateSigningKey`, migration 007 adds `retired_at`). The keyring reloads at most a minute after a rotation by another process. `Maintain` runs hourly from `main.go` and deletes expired sessions, codes and refresh tokens (an unexpired rotated or revoked refresh token stays, it is what detects reuse) and keys retired for more than `AccessTokenTTL` + 1 hour. There is no admin API endpoint for rotation.
   - Rate limiting: only the login failure limiter lives in the app (it needs the username, which a proxy cannot see). Generic request-rate limiting was built and removed on purpose: it belongs in the reverse proxy (real client IPs, burst handling, drops floods early); the README has an nginx example. `KAPU_TRUSTED_PROXIES` (`config.TrustedProxies`, `web.WithTrustedProxies`, `Server.clientIP` in `web/login.go`) makes the login limiter see real client IPs: `X-Forwarded-For` is read only when the TCP peer is a listed proxy, from the right, skipping listed proxies; a missing or malformed header falls back to the peer. Matches-everything ranges are refused. `docs/nginx.md` has the recommended nginx config (written but not run against a real nginx).
   - Not done: `client_credentials` for scopes other than `admin:config` (needs client-level scope grants), user edits and paging in the admin API, a rotation endpoint in the admin API, encryption of signing keys at rest.

Security checklist for every phase: validate redirect URIs by exact match, never log secrets/codes/tokens, `Cache-Control: no-store` on token responses, `HttpOnly`/`Secure`/`SameSite=Lax` cookies, rate-limit login, generic auth errors.
