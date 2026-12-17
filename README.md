# kapu-idp-go

A minimal identity provider (IdP) written in Go, in the spirit of [Rauthy](https://github.com/sebadob/rauthy) and Keycloak, but much smaller.

## Goals

- Small, single-binary, easy to self-host
- OpenID Connect / OAuth 2.0 (authorization code + PKCE) as the core protocol
- Users, clients and sessions with a simple storage backend

## Status

Early stage. Phases 1 to 3 are done: configuration, SQLite storage with migrations, argon2id password hashing, a `/health` endpoint, `/login` and `/logout` with sessions, the `/authorize` endpoint (issues authorization codes), and CLI commands to manage admin users and clients. The remaining OAuth/OIDC endpoints (`/token`, ...) are not implemented yet; see the roadmap in [AGENTS.md](AGENTS.md).

## Run

```sh
go run .
```

Then open http://localhost:8080.

## Administration (CLI)

The same binary has admin subcommands. They open the SQLite file directly, so run them where the database lives (e.g. `docker exec -i <container> kapu-idp-go ...`, with the same `KAPU_DB_PATH`). With no subcommand the server starts.

```sh
# The first admin. There is no bootstrap user; only admins exist until the admin API (phase 6).
# The password is prompted (twice, no echo); with piped stdin one line is read instead.
kapu-idp-go admin-user add --username alice --email alice@example.com

# Clients: you choose the ID. Redirect URIs must be https (http only for localhost)
# and are matched exactly. Confidential clients get a generated secret, shown once.
kapu-idp-go client add --id my-app --redirect-uri https://app.example.com/callback \
    --scope "openid profile email"        # add --public for a PKCE-only client without a secret
kapu-idp-go client list
kapu-idp-go client delete my-app

# The one client you must create by hand: automation (e.g. Terraform), which gets
# short-lived tokens from the client_credentials grant and creates everything else.
kapu-idp-go client add --id terraform --scope admin:config
```

Allowed scopes are `openid` (required), `profile`, `email`, `offline_access`, `admin:config` and `admin:users`. `admin:config` (manage clients and resources) is for confidential machine clients and needs no `openid`; `admin:users` (manage users) is for the separate admin web app. There is no admin UI in this server: administration happens in another app that signs in through this IdP. The token and admin API endpoints are not built yet; see the roadmap in [AGENTS.md](AGENTS.md).

## Login

`GET /login` shows the sign-in form; `POST /login` creates a 12-hour session. Cookies are `HttpOnly` and `SameSite=Lax`, and `Secure` with a `__Host-` prefix whenever `KAPU_ISSUER` is `https`. Forms carry a CSRF token. Failed logins are rate limited in memory (10 per client IP and 20 per username per 15 minutes); errors never say which of username or password was wrong. Behind a reverse proxy the limiter sees the proxy's address, since forwarded headers are not trusted yet.

## Authorization endpoint

`GET /authorize` starts the authorization code flow. Required parameters: `client_id`, `redirect_uri` (exact match against the client's registered URIs), `response_type=code`, `scope` (must include `openid` and only scopes the client may request), `code_challenge` and `code_challenge_method=S256`. PKCE is mandatory for every client, public or confidential; `plain` is rejected. `state` and `nonce` are passed through. Also supported: `prompt=none|login` and `max_age`. Not supported: request objects, `response_mode` other than `query`, consent (all clients are first-party and registered by an admin).

An unknown client or unregistered redirect URI shows an error page and never redirects. Every other error is sent to the redirect URI as `error=...&state=...`. Without a session the browser is sent to `/login?next=...` and back. The code is single-use, valid for 60 seconds and stored only as a hash. Redeeming it needs `/token`, which is not built yet.

## Configuration

Environment variables:

| Variable | Default | Description |
|---|---|---|
| `KAPU_ADDR` | `:8080` | Listen address |
| `KAPU_ISSUER` | `http://localhost:8080` | Public base URL (OIDC issuer). Must be `https` unless it points at localhost |
| `KAPU_DB_PATH` | `kapu.db` | SQLite database file (created on first start, migrations run automatically) |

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
