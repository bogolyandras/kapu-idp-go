# CHANGE2: RS256 signing keys, chosen per client

**Status: implemented** (migration 010). The open questions at the end were settled as: RSA keys are 3072 bits, and `KAPU_SIGNING_ALG` exists (default ES256). The AWS authorizer's algorithm support has still not been checked against AWS's documentation; do that before relying on this for AWS.

## Goal

Sign tokens with RS256 as well as ES256, so AWS API Gateway HTTP APIs (JWT authorizer) and other consumers that only verify RSA can validate Kapu access tokens, **while other clients keep getting ES256**. Both keys are active at the same time and each client says which one signs its tokens.

The API Gateway JWT authorizer's algorithm support should be confirmed against current AWS documentation before building. If it accepts ES256, this change is not needed for AWS.

## Design

### One active key per algorithm

Today there is exactly one active signing key. Now there is **at most one active key per supported algorithm** (`ES256`, `RS256`).

- `SigningAlg` (a constant) becomes `SupportedAlgs = {ES256, RS256}`.
- The keyring holds `active map[alg]*signingKey` instead of one `active`.
- A token is signed with the active key of the algorithm chosen for it (see below). A JWT has one signature, so one token always has one algorithm.
- **`/jwks`** publishes every key of every algorithm, retired ones included. A verifier picks the key by `kid`.
- **Verification** accepts any supported algorithm, chosen by the **key**, never by the token header: the `kid` selects a key from our own keyring and the token's `alg` header must equal that key's algorithm. This blocks algorithm confusion (`alg: none`, HS256 signed with the public key, an ES256 token against an RSA `kid`). `/userinfo`, `/introspect`, `VerifyIDTokenHint` and the admin API all go through the same `verifyJWT`, so they accept both.

### Which algorithm signs a token

- **Per client:** a new `signing_alg` on the client, `ES256` or `RS256`. It decides the algorithm of that client's **access tokens and ID tokens**, for `authorization_code`, `refresh_token` and `client_credentials` alike. This follows OIDC's `id_token_signed_response_alg`, and extends it to access tokens, which is what AWS validates.
- **Default:** a client with no value uses `KAPU_SIGNING_ALG` (`ES256` unless set). Existing clients and the built-in admin flow therefore keep ES256 with no change.
- **Changing it** takes effect for newly issued tokens. Tokens already issued stay valid, because the old key stays published. A refresh after the change returns tokens in the new algorithm.
- The admin API's own access tokens (`admin:config`, `admin:users`) are signed according to the requesting client like any other, and the admin API verifies either algorithm.

### Key lifecycle

- **Creation:** the key for an algorithm is created the first time it is needed, through the existing race-safe insert, now `InsertSigningKeyIfNoActive(ctx, alg, key)` ("no active key *of that alg*"). At startup the server also ensures a key for the default algorithm and for every algorithm a client uses, so an RSA key (about a second to generate) is never made inside a login request and is published before the first token exists.
- **Rotation:** `key rotate [--alg ES256|RS256]` rotates only that algorithm's key; the old one stays in the JWKS for `keyRetention`, as now. Without `--alg` it rotates every algorithm that currently has an active key. `RotateSigningKey(ctx, alg)` retires only the active key of `alg` (today's `UPDATE ... WHERE active = 1` gets `AND alg = ?`).
- **Integrity:** the new migration adds `CREATE UNIQUE INDEX signing_keys_one_active_per_alg ON signing_keys(alg) WHERE active = 1`, so two processes cannot both end up with an active key of one algorithm.
- **Retirement of a whole algorithm:** if no client uses RS256 any more, its active key just sits unused. Rotation never removes it automatically. Leave it; an unused key costs nothing.

### Key details

- RSA keys are **3072 bits** (`rsa.GenerateKey(rand.Reader, 3072)`), stored as unencrypted PKCS#8 DER like the EC keys. Signing is `jwt.SigningMethodRS256` from `golang-jwt/jwt/v5` (PKCS#1 v1.5 with SHA-256). No hand-rolled crypto and no new dependency. No PS256: AWS and most consumers expect RS256.
- RSA JWK (RFC 7518 section 6.3): `kty: RSA`, `use: sig`, `alg: RS256`, `kid`, `n`, `e`, base64url without padding and no leading zero bytes (`big.Int.Bytes()`). `JWK` gains `N` and `E`; `Crv`, `X`, `Y` become `omitempty`.
- Loading rejects RSA keys under 2048 bits, like it already rejects non-P-256 EC keys.
- Discovery `id_token_signing_alg_values_supported` lists both algorithms. It is the set the server can issue, since the choice is per client.

## Schema: migration `010_client_signing_alg.sql`

```sql
-- Which key signs a client's tokens. NULL = the server default (KAPU_SIGNING_ALG).
ALTER TABLE clients ADD COLUMN signing_alg TEXT
    CHECK (signing_alg IN ('ES256', 'RS256'));

-- At most one active signing key per algorithm.
CREATE UNIQUE INDEX signing_keys_one_active_per_alg ON signing_keys(alg) WHERE active = 1;
```

Never edit an applied migration. If an install somehow has several active keys of one algorithm the index creation fails; no released version creates that state (rotation retires the old key in the same transaction), so no cleanup step is planned.

## Code changes

| Area | Change |
|---|---|
| `internal/store/clients.go` | `Client.SigningAlg string` (empty = default), read and written in create, update and list. |
| `internal/store/keys.go` | `InsertSigningKeyIfNoActive` and `RotateSigningKey` take the algorithm and act per algorithm. |
| `internal/service/keys.go` | Keyring `active` map; `load` parses by `row.Alg` (EC P-256 or RSA >= 2048); `newSigningKey(alg)`; `activeKey(ctx, alg)`; `publicKey` returns key and alg; `JWKS` emits EC or RSA form; `RotateSigningKey(ctx, alg)`; `EnsureKeys` at startup. |
| `internal/service/jwt.go` | `sign(ctx, alg, ...)` picks the method from the key. `mintAccessToken` and `mintIDToken` receive the client's algorithm. `verifyJWT` parses with all supported methods and requires `t.Method.Alg() == key.alg` in the key func. |
| `internal/service/token.go`, `authorize.go`, `admin.go` | Resolve the client's algorithm (`client.SigningAlg`, else the default) wherever tokens are minted; `PutClient` validates `signing_alg`. |
| `internal/web/oidc.go` | Discovery lists both algorithms. |
| `internal/config` | `KAPU_SIGNING_ALG`, validated; startup fails on an unknown value. |
| `internal/cli/cli.go` | `key rotate --alg`; `client add --signing-alg`; `client list` shows it. |
| `docs/admin-api.md` | `signing_alg` field on `PUT /clients/{id}` (omitted = default). Note for the Terraform provider and admin frontend (a `CHANGE2` companion note, as in CHANGE1). |
| `README.md`, `docs/integration.md` | `KAPU_SIGNING_ALG`, `signing_alg`, `key rotate --alg`, and a section "Protecting an AWS HTTP API" (issuer, audience, scopes, a client with `signing_alg: RS256`). |

## Using it with AWS

1. Create a resource for the API and a client (confidential for machines, public for browsers) listing its scope, with `signing_alg: RS256`.
2. API Gateway JWT authorizer: issuer = `KAPU_ISSUER` (public HTTPS), audience = the resource's audience.
3. Other clients stay ES256 and are unaffected.

## Rollout

1. Deploy. Migration 010 runs. Every client has `NULL`, so behaviour is unchanged and only ES256 exists.
2. Set `signing_alg: RS256` on the AWS-facing client. The server creates the RSA key at the next startup, or on first use if started earlier.
3. That client's new tokens are RS256. Its older ES256 tokens still verify. Rolling back means setting the field back to `ES256` (or removing it).

## Tests

Next to the code, using `store.Open(ctx, ":memory:")`:

- Two clients with different algorithms get differently signed access and ID tokens from the same server, and both verify via `/userinfo` and the admin API check.
- `/jwks` holds an EC and an RSA key at once, in the right form, and `n`/`e` round-trip through an independent library (`go-jose` or similar in a test) to catch encoding mistakes.
- `key rotate --alg RS256` retires only the RSA key; an ES256 token and an older RS256 token both still verify.
- The unique index: a second active key of one algorithm is refused. Concurrent first use creates one key.
- Algorithm confusion is rejected: RS256 header with an EC `kid` and the reverse, `alg: none`, HS256 signed with public key bytes.
- Changing a client's algorithm: the next refresh yields the new algorithm and the old token still verifies.
- `client_credentials` honours the client's algorithm.
- Loading rejects an RSA key under 2048 bits and an unsupported `alg` row; config and `PutClient` reject unknown algorithms.

Finish with `go vet ./... && go test ./...`.

## Out of scope

- PS256, EdDSA, more than one active key per algorithm, or signing one token twice.
- Per-resource algorithm (the client decides; a resource server accepts what its clients get).
- Encrypting keys at rest (still a known gap) and a key rotation endpoint in the admin API.

## Open questions (settled)

- Key size: 3072 bits (2048 would save about 170 bytes per token; loading still accepts RSA keys of 2048 bits or more).
- `KAPU_SIGNING_ALG` stays, default ES256: handy when most clients are RSA-only.

## Companion note: Terraform provider and admin frontend

Both live in other repos and need a small follow-up:

- **Terraform provider:** `kapu_client` gets an optional `signing_alg` (`ES256` or `RS256`). Leaving it out sends no `signing_alg`, and the server resets the client to its default, so Terraform stays the source of truth. The value read back from `GET /clients/{id}` is `null` for the default.
- **Admin frontend:** show and edit `signing_alg` on a client (a select with "server default", `ES256`, `RS256`).
- Key rotation stays CLI-only (`key rotate [--alg]`); there is no admin API endpoint for it.
