# kapu-idp-go

A minimal identity provider (IdP) written in Go, in the spirit of [Rauthy](https://github.com/sebadob/rauthy) and Keycloak, but much smaller.

## Goals

- Small, single-binary, easy to self-host
- OpenID Connect / OAuth 2.0 (authorization code + PKCE) as the core protocol
- Users, clients and sessions with a simple storage backend

## Status

Early stage. Currently only a bare HTTP server with `/` and `/health`.

## Run

```sh
go run .
```

Then open http://localhost:8080.
