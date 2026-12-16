# kapu-idp-go

A minimal identity provider (IdP) written in Go, in the spirit of [Rauthy](https://github.com/sebadob/rauthy) and Keycloak, but much smaller.

## Goals

- Small, single-binary, easy to self-host
- OpenID Connect / OAuth 2.0 (authorization code + PKCE) as the core protocol
- Users, clients and sessions with a simple storage backend

## Status

Early stage. Phase 1 (foundations) is done: configuration, SQLite storage with migrations, argon2id password hashing and a `/health` endpoint that checks the database. The OAuth/OIDC endpoints are not implemented yet; see the roadmap in [AGENTS.md](AGENTS.md).

## Run

```sh
go run .
```

Then open http://localhost:8080.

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
