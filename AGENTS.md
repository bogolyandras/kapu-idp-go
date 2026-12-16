# AGENTS.md

Project: `kapu-idp-go`, a minimal OpenID Connect / OAuth 2.0 identity provider in Go (similar to Rauthy or Keycloak, but small).

- Keep it minimal: prefer the standard library, add dependencies only when clearly needed.
- Security first: no hand-rolled crypto, hash passwords with argon2id or bcrypt, validate all redirect URIs strictly.
- Run: `go run .` (listens on `:8080`). Check: `go vet ./... && go test ./...`.
- Update `README.md` when behaviour or setup changes.
