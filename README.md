# kapu-idp-go

[![CI](https://github.com/bogolyandras/kapu-idp-go/actions/workflows/ci.yml/badge.svg)](https://github.com/bogolyandras/kapu-idp-go/actions/workflows/ci.yml)

A minimal identity provider (IdP) written in Go, in the spirit of [Rauthy](https://github.com/sebadob/rauthy) and Keycloak, but much smaller.

## Goals

- Small, single-binary, easy to self-host
- OpenID Connect / OAuth 2.0 (authorization code + PKCE) as the core protocol
- Users, clients and sessions with a simple storage backend

## Status

Phases 1 to 8 are done: configuration, SQLite storage with migrations, argon2id password hashing, a `/health` endpoint, `/login` and `/logout` with sessions, the `/authorize` endpoint (issues authorization codes), CLI commands to manage admin users and clients, the `/token` endpoint, and the OIDC surface (signed JWT access and ID tokens, discovery, JWKS, `/userinfo`). Resources, roles and assignments drive token scopes and audiences, and the admin REST API (`/admin/api/v1`, see [docs/admin-api.md](docs/admin-api.md)) manages clients, resources, users and assignments. Phase 8 hardening adds token revocation and introspection, RP-initiated logout, signing-key rotation and cleanup of expired rows. See the roadmap in [AGENTS.md](AGENTS.md).

## Run

```sh
go run .
```

Then open http://localhost:8080.

## Administration (CLI)

The same binary has admin subcommands. They open the SQLite file directly, so run them where the database lives (e.g. `docker exec -i <container> kapu-idp-go ...`, with the same `KAPU_DB_PATH`). With no subcommand the server starts.

```sh
# The first admin. There is no bootstrap user; regular users are created through the admin API.
# The password is prompted (twice, no echo); with piped stdin one line is read instead.
kapu-idp-go admin-user add --username alice --email alice@example.com

# Clients: you choose the ID. Redirect URIs must be https (http only for localhost)
# and are matched exactly. Confidential clients get a generated secret, shown once.
kapu-idp-go client add --id my-app --redirect-uri https://app.example.com/callback \
    --scope "openid profile email"        # add --public for a PKCE-only client without a secret
# Grants default from the scopes (offline_access adds refresh_token; only admin:config and resource
# scopes, e.g. billing:read, mean client_credentials); override with --grants "authorization_code refresh_token".
kapu-idp-go client list
kapu-idp-go client delete my-app

# The one client you must create by hand: automation (e.g. Terraform), which gets
# short-lived tokens from the client_credentials grant and creates everything else.
kapu-idp-go client add --id terraform --scope admin:config
```

Allowed scopes are `openid` (required), `profile`, `email`, `groups`, `offline_access`, `admin:config` and `admin:users`. A client may also list scopes defined by resources (for example `billing:read`); scope names are unique across resources. `admin:config` (manage clients and resources) is for confidential machine clients and needs no `openid`; `admin:users` (manage users) is for the separate admin web app. There is no admin UI in this server: administration happens in another app that signs in through this IdP. Use the CLI only for the bootstrap: the first admin and the `terraform` client (scope `admin:config` only); `client add` warns for anything else, because clients created by hand are not in Terraform state. Everything else goes through the [admin API](docs/admin-api.md).

## Login

`GET /login` shows the sign-in form; `POST /login` creates a 12-hour session. Cookies are `HttpOnly` and `SameSite=Lax`, and `Secure` with a `__Host-` prefix whenever `KAPU_ISSUER` is `https`. Forms carry a CSRF token. Failed logins are rate limited in memory (10 per client IP and 20 per username per 15 minutes); errors never say which of username or password was wrong. Behind a reverse proxy the limiter sees the proxy's address unless you set `KAPU_TRUSTED_PROXIES` (see [Configuration](#configuration) and [docs/nginx.md](docs/nginx.md)).

## Authorization endpoint

`GET /authorize` starts the authorization code flow. Required parameters: `client_id`, `redirect_uri` (exact match against the client's registered URIs), `response_type=code`, `scope` (must include `openid` and only scopes the client may request), `code_challenge` and `code_challenge_method=S256`. PKCE is mandatory for every client, public or confidential; `plain` is rejected. `state` and `nonce` are passed through. Also supported: `prompt=none|login` and `max_age`. Not supported: request objects, `response_mode` other than `query`, consent (all clients are first-party and registered by an admin).

An unknown client or unregistered redirect URI shows an error page and never redirects. Every other error is sent to the redirect URI as `error=...&state=...`. Without a session the browser is sent to `/login?next=...` and back. The code is single-use, valid for 60 seconds and stored only as a hash. Redeeming it needs `/token`.

## Token endpoint

For building a client against this API, see [docs/integration.md](docs/integration.md).

`POST /token` (form-encoded body; parameters in the URL query are ignored). Clients authenticate with HTTP Basic (`client_secret_basic`) or `client_id` + `client_secret` in the body (`client_secret_post`); public clients send only `client_id`. Each client has an allowed-grants list (`authorization_code`, `refresh_token`, `client_credentials`) and gets `unauthorized_client` for any other.

- `authorization_code`: needs `code`, the exact `redirect_uri` of the authorize request and the PKCE `code_verifier`. A code works once; replaying it revokes the refresh tokens issued from it.
- `refresh_token`: issued only when the client has the grant and the code carried `offline_access`. Every use rotates the token (30 days, sliding). Presenting an already-rotated token revokes the whole family. `scope` may narrow, never widen. Refreshing is re-checked against the current state: the token stops working (`invalid_grant`, family revoked) if the user is no longer an admin or lost the role behind a scope, or if the client no longer lists that scope.
- `client_credentials`: confidential clients with the grant. Grants `admin:config` and the resource scopes the client lists (not `openid`, `admin:users` or other user scopes), no refresh token and no ID token. The token has `client_id` and no `sub`, and `aud` is the resource. It is for one resource, so a request that spans two is `invalid_scope`; a client that lists scopes of several resources must send `scope`. Without `scope` it gets everything it lists. A resource server tells machine callers by the missing `sub`.

Responses are `Cache-Control: no-store`; errors are the RFC 6749 JSON (`invalid_client` is 401). Access tokens last 10 minutes.

### Revocation, introspection and logout

- `POST /revoke` (RFC 7009): form body `token`, client authenticated like `/token` (public clients send `client_id`). Revoking a refresh token revokes its whole family. It answers `200` whether or not the token existed or belonged to the client, so it cannot be used to probe tokens. Access tokens are stateless JWTs and simply expire (10 minutes). Browser apps may call it from their own redirect URI origins, like `/token`.
- `POST /introspect` (RFC 7662): confidential clients only (a resource server is a confidential client; public clients get `invalid_client`). Anything that is not a currently valid token, including an expired or rotated one, is `{"active": false}` and nothing else. An access token is active while its signature, issuer and expiry check out and its client and user still exist. A refresh token can only be introspected by the client it was issued to. No CORS.
- `GET` or `POST /end_session` (OIDC RP-Initiated Logout 1.0, advertised as `end_session_endpoint`): parameters `id_token_hint` (an ID token from this server, may be expired), `client_id`, `post_logout_redirect_uri` and `state`. If the browser has a session, the user is asked to confirm first, so another site cannot sign people out silently; the confirming POST needs the CSRF token. The browser is then redirected to `post_logout_redirect_uri` with `state`, but only if that URI is in the client's `post_logout_redirect_uris` (exact match, set through the admin API) and the client is known from the hint or `client_id`. Otherwise an error page is shown and nothing is redirected to.

### Tokens, discovery and `/userinfo`

- **Signing keys:** two algorithms, ES256 (P-256, the default) and RS256 (RSA 3072), with one active key per algorithm, both published at `/jwks`. Each client picks the algorithm for its access and ID tokens with `signing_alg` (admin API, or `client add --signing-alg`); a client without one uses `KAPU_SIGNING_ALG`. Use RS256 for consumers that only verify RSA, such as an AWS API Gateway JWT authorizer (see [docs/integration.md](docs/integration.md#protecting-an-aws-http-api)). At startup the server creates the key of every supported algorithm, so both are in `/jwks` from the first start; keys are stored in `signing_keys` as PKCS#8 DER. They are not encrypted at rest, so protect the database file like a private key. Rotate with `kapu-idp-go key rotate [--alg ES256|RS256]` (run where the database lives; without `--alg` every algorithm that has a key is rotated): the new key signs from then on (a running server picks it up within a minute) and the old one stays in `/jwks` for an hour and ten minutes, so tokens already issued keep verifying, then it is deleted. A token is verified with the algorithm of the key its `kid` names, never the one its header claims.
- **Access token** (JWT, header `typ: at+jwt`): `iss`, `aud`, `client_id`, `scope`, `iat`, `exp`, `jti`, plus `sub` (the user ID) for user tokens. Machine tokens (`client_credentials`) have no `sub`. `aud` comes from the scopes: a resource scope puts that resource's audience in `aud`, `admin:*` scopes use `<issuer>/admin/api`, and with `openid` the issuer is added too (so `aud` can be an array and the token also works at `/userinfo`). A token is for one resource: a request mixing scopes of two resources is `invalid_scope`. A user only gets a resource scope if one of their roles grants it, and a refresh token stops working (`invalid_grant`) once the user loses the role (or admin rights) behind a scope it carries.
- **ID token** (JWT): `iss`, `sub`, `aud` (the client ID), `iat`, `exp`, `auth_time` and `nonce` if the authorize request had one. It is returned from `authorization_code` and, without `nonce`, from `refresh_token`; never for `client_credentials`. Profile and email claims are only in `/userinfo`. With the `groups` scope and a scope of one resource it also has `groups`: the groups granted by the user's roles on that resource (see [docs/integration.md](docs/integration.md#groups-for-apps-such-as-forgejo)); the claim is omitted when there are none.
- `GET /.well-known/openid-configuration` and `GET /jwks` are public and readable from any origin.
- `GET` or `POST /userinfo` takes `Authorization: Bearer <access token>` (never a query or body parameter). It returns `sub`, plus `preferred_username` with the `profile` scope, `email` with the `email` scope, and `groups` under the same conditions as in the ID token. Every failure is a bare 401 with `WWW-Authenticate: Bearer`: bad signature, expired, machine token, ID token, deleted user. CORS follows `/token`: only the origins of the token's client.

CORS: `OPTIONS /token` answers preflights for the origin of any registered redirect URI, and a `/token` response carries `Access-Control-Allow-Origin` only for the authenticated client's own redirect URI origins (no credentials, never `*`). Machine clients get no CORS headers.

## Configuration

Environment variables:

| Variable | Default | Description |
|---|---|---|
| `KAPU_ADDR` | `:8080` | Listen address |
| `KAPU_ISSUER` | `http://localhost:8080` | Public base URL (OIDC issuer). Must be `https` unless it points at localhost |
| `KAPU_ADMIN_ADDR` | *(empty)* | Optional separate listen address for the admin API (e.g. `127.0.0.1:9090`). When set, the admin API is **not** served on `KAPU_ADDR`. Tokens and their audience (`<issuer>/admin/api`) are the same either way |
| `KAPU_TRUSTED_PROXIES` | *(empty)* | Comma-separated IPs or CIDR ranges of reverse proxies whose `X-Forwarded-For` header is believed (e.g. `127.0.0.1` or `10.0.0.0/8`). Used for the failed-login limiter. The header is read only when the connection comes from a listed proxy, from the right, skipping listed proxies. Empty: the header is ignored. Ranges that match everything are refused |
| `KAPU_SIGNING_ALG` | `ES256` | Signing algorithm (`ES256` or `RS256`) for clients that do not set `signing_alg` themselves. Both keys are always published at `/jwks` |
| `KAPU_DB_PATH` | `kapu.db` | SQLite database file (created on first start, migrations run automatically) |

**Rate limiting and proxies:** the server only limits failed logins (see above). Limit request rates on the other endpoints (`/token`, `/authorize`, `/revoke`, `/introspect`, `/end_session`, the admin API) in your reverse proxy, which sees real client addresses and rejects floods before they reach the app. See [docs/nginx.md](docs/nginx.md) for a recommended nginx configuration. Behind a proxy, set `KAPU_TRUSTED_PROXIES` so the login limiter sees real client addresses instead of the proxy's.

If `KAPU_ISSUER` is unset the server starts with the localhost default and logs a warning; always set it in production. At startup the admin resource's audience is re-synced to the issuer, and once an hour expired sessions, authorization codes and refresh tokens and retired signing keys are deleted.

In Docker, keep the database on a volume, e.g. `-e KAPU_DB_PATH=/data/kapu.db -v kapu-data:/data` (the image runs as `nonroot`, so the volume must be writable by that user).

## Docker

CI publishes a multi-arch image (`linux/amd64`, `linux/arm64`) to GHCR, so it also runs on a Raspberry Pi with a 64-bit OS:

```sh
docker run -p 8080:8080 ghcr.io/bogolyandras/kapu-idp-go:latest
```

To build the image locally, build the binary first; the Dockerfile only copies it in:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/linux/amd64/kapu-idp-go .
docker build -t kapu-idp-go .
```
