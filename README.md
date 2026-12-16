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
