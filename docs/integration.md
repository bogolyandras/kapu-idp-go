# Integrating with kapu-idp-go

This is for people and agents building an application or tool that signs in through this identity provider (IdP). It describes what works **today**. Read [What is not built yet](#what-is-not-built-yet) before relying on anything not listed here.

Examples use `https://idp.example` for the issuer. Locally it is `http://localhost:8080` (the `KAPU_ISSUER` setting).

Each section is marked **stable** (will not change incompatibly) or **will change**.

## Overview

- One IdP instance is one realm: one issuer, one user directory. Many apps are separate *clients*.
- OAuth 2.0 authorization code flow with mandatory PKCE (S256) for browser apps; `client_credentials` for machines. No implicit, password or `plain` PKCE.
- Users sign in on the IdP's own login page. Your app never sees their password.
- There is no admin UI and no admin API yet. Clients are created with the CLI where the database lives (see [Registering a client](#registering-a-client)).

## Registering a client

An operator runs this where the IdP's database is (e.g. `docker exec`):

```sh
# Browser app (SPA): public client, PKCE only, no secret.
kapu-idp-go client add --id my-spa --public --scope "openid profile offline_access" \
    --redirect-uri https://app.example/callback

# Server-side web app: confidential client, a secret is generated and shown once.
kapu-idp-go client add --id my-web --scope "openid profile" \
    --redirect-uri https://web.example/callback

# Automation (e.g. Terraform): machine-only client, client_credentials.
kapu-idp-go client add --id terraform --scope admin:config
```

You get back the client ID you chose and, for confidential clients, a secret. **Store the secret immediately; it cannot be retrieved later.**

Rules (**stable**):
- Redirect URIs are compared by **exact string match**. No wildcards, no fragments, no credentials in the URL. Must be `https`, except `http` for `localhost`, `127.0.0.1` and `::1`.
- Scopes a client may request: `openid` (required for the browser flow), `profile`, `email`, `groups`, `offline_access`, `admin:config`, `admin:users`.
- `admin:config` only for confidential clients. `admin:users` only reaches users who are admins.
- Grants are derived from the scopes: `offline_access` adds `refresh_token`; a client whose scopes are only `admin:config` and resource scopes gets `client_credentials`. An operator can override with `--grants`.

## Browser flow (authorization code + PKCE)

### 1. Create the PKCE pair

- `code_verifier`: 43 to 128 characters from `A-Z a-z 0-9 - . _ ~`, random per login. Keep it in your app.
- `code_challenge` = base64url (no padding) of SHA-256 of the verifier.

### 2. Send the browser to `/authorize` (**stable**)

```
GET https://idp.example/authorize
    ?client_id=my-spa
    &redirect_uri=https://app.example/callback
    &response_type=code
    &scope=openid%20profile%20offline_access
    &state=<random>
    &code_challenge=<challenge>
    &code_challenge_method=S256
```

This is a normal browser navigation (redirect the page). **Never call it with `fetch`.** If the user has no session the IdP shows its login page and then continues; your app just receives the final redirect.

| Parameter | Notes |
|---|---|
| `client_id`, `redirect_uri` | Must match a registered client and URI exactly. |
| `response_type` | Must be `code`. |
| `scope` | Must include `openid` and only scopes the client may request. |
| `code_challenge`, `code_challenge_method` | Required. Method must be `S256`. |
| `state` | Recommended; returned unchanged. Use it for CSRF protection. |
| `nonce` | Optional, stored with the code (used once ID tokens exist). |
| `prompt` | `none` (never show UI; error `login_required` if not signed in) or `login` (force re-authentication). `consent` and `select_account` are ignored. |
| `max_age` | Seconds; forces re-authentication if the session is older. |

No other parameters are supported. A repeated parameter is an error. `request` and `request_uri` are rejected. `response_mode` may only be `query`.

### 3. Handle the redirect back

Success: `redirect_uri?code=<code>&state=<state>`. The code is single-use and valid for **60 seconds**.

Failure: `redirect_uri?error=<code>&error_description=<text>&state=<state>` with one of `invalid_request`, `unsupported_response_type`, `invalid_scope`, `login_required`, `request_not_supported`, `request_uri_not_supported`.

If `client_id` or `redirect_uri` is unknown or not registered, the IdP shows an error page and **does not redirect**, so you will not receive anything. Check your registration first when debugging.

Always compare the returned `state` with the one you sent.

### 4. Exchange the code at `/token`

```sh
curl -s https://idp.example/token \
  -d grant_type=authorization_code \
  -d client_id=my-spa \
  -d code=<code> \
  -d redirect_uri=https://app.example/callback \
  -d code_verifier=<verifier>
```

Response:

```json
{
  "access_token": "…",
  "token_type": "Bearer",
  "expires_in": 600,
  "scope": "openid profile offline_access",
  "refresh_token": "…",
  "id_token": "…"
}
```

`access_token` and `id_token` are JWTs signed with the client's algorithm (ES256 unless the client has `signing_alg: RS256`; see the `alg` header). Verify the `id_token` with the keys at `/jwks` (check `iss`, `aud` = your client ID, `exp` and the `nonce` you sent). Treat the `access_token` as opaque in your client: it is meant for the IdP's `/userinfo` and for APIs. An API checks the signature, `iss`, `exp` and that its own audience is in `aud` (a string or an array), then the `scope` claim. `GET /.well-known/openid-configuration` lists all endpoints, so OIDC libraries can be pointed at the issuer URL alone. `GET /userinfo` with `Authorization: Bearer <access_token>` returns `sub`, and `preferred_username` / `email` with the `profile` / `email` scopes.

`refresh_token` is present only if the client has the `refresh_token` grant **and** the authorize request asked for `offline_access`.

## Token endpoint reference (**stable**)

`POST /token`, body `application/x-www-form-urlencoded` (JSON bodies are rejected; parameters in the URL query are ignored). Responses are JSON with `Cache-Control: no-store`.

### Client authentication

| Client type | How |
|---|---|
| Public (no secret) | Send `client_id` in the body. Sending a secret is an error. |
| Confidential, `client_secret_basic` | `Authorization: Basic base64(urlencode(client_id) ":" urlencode(client_secret))`. URL-encode both values first (RFC 6749 section 2.3.1). |
| Confidential, `client_secret_post` | `client_id` and `client_secret` in the body. |

Use one method only. Combining them, or sending mismatched IDs, is `invalid_request`.

### Grants

| `grant_type` | Parameters | Result |
|---|---|---|
| `authorization_code` | `code`, `redirect_uri` (same as in `/authorize`), `code_verifier` | access token, plus refresh token if allowed |
| `refresh_token` | `refresh_token`, optional `scope` (may only narrow) | new access token **and a new refresh token** |
| `client_credentials` | optional `scope` | access token only (confidential clients; `admin:config` or the resource scopes the client lists, one resource per token) |

### Refresh tokens: rotate on every use

Each refresh returns a **new** refresh token and invalidates the old one. Store the new one before using it. Lifetime is 30 days from the last refresh.

If an old (already rotated) refresh token is presented again, the IdP assumes it was stolen and **revokes the entire chain**, including the newest token; the user must sign in again. Two tabs refreshing at once with the same token will trigger this, so serialise refreshes in your app.

Replaying an authorization code does the same to refresh tokens issued from that code.

### Errors

JSON: `{"error": "...", "error_description": "..."}`. Descriptions are deliberately generic.

| `error` | HTTP | Meaning |
|---|---|---|
| `invalid_request` | 400 | Missing, repeated or malformed parameter; wrong content type. |
| `invalid_client` | 401 | Unknown client or wrong or missing secret (indistinguishable on purpose). With Basic auth the response has `WWW-Authenticate: Basic`. |
| `invalid_grant` | 400 | Code or refresh token is wrong, expired, already used, issued to another client, or the `redirect_uri` or PKCE verifier does not match. |
| `unauthorized_client` | 400 | The client may not use this grant type. |
| `unsupported_grant_type` | 400 | Unknown `grant_type`. |
| `invalid_scope` | 400 | Requested scope is not allowed. |
| `server_error` | 500 | Unexpected failure. |

### CORS (browser apps calling `/token`)

- `OPTIONS /token` answers preflights for the origin of any registered redirect URI.
- The actual response includes `Access-Control-Allow-Origin` only for the authenticated client's **own** redirect URI origins. Never `*`, never credentials.
- Machine clients get no CORS headers (they are not browsers).
- `/authorize` has no CORS: it is navigation only.

## Machine flow (`client_credentials`)

```sh
curl -s -u terraform:<secret> -d grant_type=client_credentials https://idp.example/token
```

```json
{"access_token": "…", "token_type": "Bearer", "expires_in": 600, "scope": "admin:config"}
```

No refresh token and no ID token: request a new access token when it expires (10 minutes). If your secret contains special characters and you use `-u`, URL-encode it first.

## Scopes

| Scope | Who | Meaning |
|---|---|---|
| `openid` | browser flow | Required to start the browser flow. |
| `profile`, `email` | browser flow | Accepted and recorded. They have **no effect yet** (no ID token or `/userinfo`). |
| `groups` | browser flow | Releases the `groups` claim (ID token and `/userinfo`): the groups of the user's roles on the resource whose scope is also requested. See [Groups](#groups-for-apps-such-as-forgejo). |
| `offline_access` | browser flow | Allows a refresh token. |
| `admin:config` | confidential machine clients | Reserved for the admin API (manage clients and resources). Only the CLI can give it to a client; the admin API cannot. |
| resource scopes (e.g. `billing:read`) | users with a role, or confidential machine clients | Defined by a resource. A machine client lists them and gets them from `client_credentials`; the token has no `sub`. |
| `admin:users` | admin users via the admin app | Reserved for the admin API (manage users). Only issued to users marked admin. |

## Groups (for apps such as Forgejo)

A resource defines **groups** next to its scopes, and each role lists the scopes and groups it grants. A user's groups on a resource are the groups of the roles they hold there. Group names are unique per resource only, so `admin` can exist on several resources, and two instances of the same app (`forgejo-a`, `forgejo-b`) each get their own.

The `groups` claim is in the ID token and in `/userinfo` only when **all** of these hold:

1. the client lists, and the request asks for, `openid` and `groups`;
2. the request also asks for one scope of the resource (that is how the server knows whose groups to release, a token being for one resource);
3. the user holds a role with groups on that resource.

Otherwise the claim is absent (never an empty list). `client_credentials` tokens never have it. It is computed when the token is issued, so a role removed from a user takes effect at the next refresh or `/userinfo` call.

Example, a Forgejo instance whose resource `forgejo-a` has the scope `forgejo-a:login` and the groups `admin` and `user`: register the client with scopes `openid profile email groups forgejo-a:login`, add the same scopes to the OAuth2 login source in Forgejo, set the claim name to `groups`, and the admin group to `admin`.

## Protecting an AWS HTTP API

An API Gateway HTTP API can check Kapu access tokens with a JWT authorizer, so Lambdas behind it only see authenticated calls. Check AWS's current documentation for the algorithms its authorizer accepts; RS256 is the safe choice, which is why clients can opt into it.

1. Create a resource for the API (its `audience` is what the authorizer checks) and a client that lists the resource's scope, with `signing_alg: RS256`. Use a confidential client with `client_credentials` for machines, or a public client with the browser flow for users. Other clients keep ES256 and are unaffected.
2. In API Gateway, add a JWT authorizer: **issuer** = `KAPU_ISSUER` (public HTTPS, exactly as in the token's `iss`), **audience** = the resource's audience. API Gateway fetches `<issuer>/.well-known/openid-configuration` and then `/jwks`, and picks the RSA key by `kid`.
3. Require scopes per route if you want them; the authorizer reads the `scope` claim.
4. The Lambda receives the verified claims in `event.requestContext.authorizer.jwt.claims` (`sub`, `client_id`, `scope`, ...).

Changing a client's `signing_alg` only affects tokens issued afterwards. Tokens already issued keep verifying until they expire, because the old key stays published.

## What is not built yet

Do **not** build against these; they are planned (see the roadmap in [AGENTS.md](../AGENTS.md)).

| Missing | Effect today | Planned |
|---|---|---|
| Creating resources, scopes and roles | Resources, roles and `aud` work, but there is no way to create them on a running server yet. | Phase 7 (admin API) |
| Admin API (`/admin/api/v1/...`) | Nothing consumes `admin:config` or `admin:users` yet. Clients are created with the CLI only. | Phase 7 |
| `/revoke`, `/introspect`, RP-initiated logout | Not available. Refresh tokens cannot be revoked by a client; a user's IdP session can only end through the IdP's own logout. | Phase 8 |
| Non-admin users | Only admin users exist, created with `admin-user add`. | With the admin API |
| Consent screen | None. All clients are first-party, registered by an operator. | Later |
| `iss` in the authorization response (RFC 9207) | Not sent. | Not scheduled |

## What will change (**will change**)

- The `aud` of access tokens: it comes from the resource that owns the requested scopes, plus the issuer when `openid` is requested. The signing key will rotate in phase 8, so always fetch keys by `kid` from `/jwks` and re-fetch on an unknown `kid`; do not pin a key.
- Admin API request shapes are not designed yet.

## Quick checklist for an app developer

1. Ask the operator to register your client; get the client ID (and secret if confidential).
2. Generate a fresh `state` and PKCE pair per login; keep the verifier.
3. Redirect to `/authorize`; verify `state` on return.
4. POST to `/token`; keep the refresh token and replace it after every refresh.
5. Treat `invalid_grant` on refresh as "signed out": start a new login.
