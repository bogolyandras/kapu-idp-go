# Planned: `/verify`, a bearer-token check for reverse proxies

**Status: planned, not implemented.** This page describes a feature that does not exist yet. Nothing here works against the current server. It was prototyped once and removed, because the need was not settled; this is the design to build from if it comes back.

## Goal

Let backends run with **no authentication code of their own**. A reverse proxy (nginx `auth_request`, Traefik forward auth, Caddy `forward_auth`) asks Kapu whether a request's bearer token is valid, and passes the answer's identity headers to the backend. The backend trusts the proxy and nothing else.

```
browser/SPA ── Authorization: Bearer <JWT> ──► nginx ──subrequest──► Kapu /verify
                                                 │                      │ 200 + identity headers
                                                 └──── proxy_pass ──────┘ (or 401 / 403)
                                                        ▼
                                                     backend (reads X-Auth-Request-*)
```

The token is obtained by the web app or client itself with the authorization code + PKCE flow (see [the client example](#client-side-example)). `/verify` only checks the result.

## Scope: bearer JWTs only

- It reads `Authorization: Bearer <access token>` and nothing else.
- It reads no cookie and never redirects to the login page. A plain browser page load, which has no `Authorization` header, gets `401`.
- It is not a replacement for oauth2-proxy. For server-rendered pages that must bounce to the login page, keep using oauth2-proxy. The two can run side by side, with oauth2-proxy on the page routes and `/verify` on the API routes.
- Kapu's own session cookie is not involved. It is scoped to the IdP's host and exists only for `/authorize`.

## Request and response

`/verify` accepts any HTTP method, because nginx forwards the original request's method to the subrequest.

| Input | Meaning |
|---|---|
| `Authorization: Bearer <token>` | Required. A token in the query string or body is never read. |
| `?aud=<audience>` | Optional. The audience the protected app expects. Default is the issuer, which tokens with the `openid` scope carry. |
| `?scope=<a b c>` | Optional, space-separated. Scopes the token must hold. |

| Response | When |
|---|---|
| `200`, no body | The token is valid and holds every required scope. |
| `401` + `WWW-Authenticate: Bearer` | Missing, malformed, badly signed, expired or wrongly addressed token, or an ID token or admin token. |
| `403` + `WWW-Authenticate: Bearer error="insufficient_scope"` | The token is valid but lacks a scope from `?scope=`. |

All responses carry `Cache-Control: no-store`. Failures never say why beyond that.

On `200` the identity is returned in response headers, named like oauth2-proxy's `--set-xauthrequest` so nginx configs work with either:

| Header | Value |
|---|---|
| `X-Auth-Request-User` | the user ID (`sub`) |
| `X-Auth-Request-Preferred-Username` | the username |
| `X-Auth-Request-Email` | the email |
| `X-Auth-Request-Client` | the client ID (Kapu-specific) |
| `X-Auth-Request-Scope` | the token's scopes (Kapu-specific) |

The three user headers are absent for machine (`client_credentials`) tokens, which have no `sub`.

## Checks

In order, all of them failures of `401` unless noted:

1. Signature (ES256 or RS256, against Kapu's own keys), `iss`, `exp` and `typ: at+jwt`. These are the checks the admin API and `/userinfo` already use (`service.VerifyAccessTokenFor`).
2. Audience equals `?aud=`, or the issuer when absent.
3. The scopes `admin:config` and `admin:users` are never accepted. They have their own tiers and audience, and a proxy must not be a way to use them.
4. The token's client still exists, and the user (if any) still exists. A deleted client or user stops working on the next call instead of when the token expires after 10 minutes.
5. Each `?scope=` scope is in the token **and** still listed by its client (`403` otherwise). A scope removed from a client is revoked even though the token still says it.

Unlike local JWT validation in a backend, steps 4 and 5 need a database lookup per call. That is the reason to call `/verify` rather than validate JWTs locally.

## Proxy configuration

Sketch for the protected app's nginx. Rate-limit `/verify` on the IdP side and, optionally, cache answers for a few seconds on the app side. A cache bounds how long a deleted user keeps working (the cache lifetime), so keep it short.

```nginx
location /api/ {
    auth_request /_kapu_verify;
    auth_request_set $kapu_user  $upstream_http_x_auth_request_user;
    auth_request_set $kapu_name  $upstream_http_x_auth_request_preferred_username;
    auth_request_set $kapu_email $upstream_http_x_auth_request_email;
    # Overwrite, never append: a client must not be able to send these itself.
    proxy_set_header X-User     $kapu_user;
    proxy_set_header X-Username $kapu_name;
    proxy_set_header X-Email    $kapu_email;
    proxy_pass http://backend;
}

location = /_kapu_verify {
    internal;
    proxy_pass https://id.example.com/verify?aud=https%3A%2F%2Fapi.example.com&scope=api:read;
    proxy_pass_request_body off;
    proxy_set_header Content-Length "";
    proxy_set_header Host id.example.com;
}
```

## Security notes

- **The backend must be reachable only through the proxy.** Otherwise anyone who can reach it can send `X-User: admin`. Bind it to localhost or a private network, or restrict it by firewall.
- The proxy must overwrite the identity headers on every request, as above.
- Rate-limit `/verify` in nginx on the IdP (about 50 r/s per proxy address is a starting point). Every protected request calls it.
- `/verify` leaks nothing a token holder does not already know. It reveals only whether their own token is valid.

## Open questions

- Whether to accept resource tokens without `?aud=` (that is, skip the audience check). Not planned: scope names are globally unique, but an audience check is a useful second guard.
- Whether to add an ID-token mode. Not planned; ID tokens are not credentials for APIs.
- Optional `Cache-Control` hints so a proxy can cache answers safely. Left to the proxy for now.
- Per-client "allowed audiences" on `/verify` calls, to stop one proxy asking about audiences that are not its own. Not needed while the answer reveals nothing secret.

## Client-side example

The web app signs the user in and attaches the access token to API calls. The most widely used and best-maintained choice is **[`oidc-client-ts`](https://github.com/authts/oidc-client-ts)**: framework-independent, it reads Kapu's discovery document, does authorization code + PKCE (S256), stores the user, and renews tokens. For React, **[`react-oidc-context`](https://github.com/authts/react-oidc-context)** is a thin wrapper around it from the same maintainers. Solid has no official wrapper that I know of, so use `oidc-client-ts` directly there. A more minimal, standards-focused alternative is **[`oauth4webapi`](https://github.com/panva/oauth4webapi)** (no framework, no storage, you wire the steps yourself). All package names and options here are from memory; check each project's current documentation.

### Register the client in Kapu (public, PKCE)

```
kapu-idp-go client add --id my-spa --public \
    --redirect-uri https://app.example.com/callback \
    --scope "openid profile email offline_access"
```

Redirect URIs match exactly, and CORS on `/token` is derived from them, so the browser can call it directly. Keep `offline_access` if you want refresh tokens. Without it, `oidc-client-ts` has no refresh token to renew with.

### Framework-independent (`oidc-client-ts`)

```ts
import { UserManager, WebStorageStateStore } from "oidc-client-ts";

export const auth = new UserManager({
  authority: "https://id.example.com",          // Kapu's issuer; discovery is read from here
  client_id: "my-spa",
  redirect_uri: "https://app.example.com/callback",
  post_logout_redirect_uri: "https://app.example.com/",  // must be registered via the admin API
  response_type: "code",                         // PKCE (S256) is on by default
  scope: "openid profile email offline_access",
  userStore: new WebStorageStateStore({ store: window.sessionStorage }),
  automaticSilentRenew: true,                    // uses the refresh token
});

// Start sign-in (redirects to Kapu's login page).
export const login = () => auth.signinRedirect();

// In the page served at /callback:
export async function handleCallback() {
  await auth.signinCallback();                   // exchanges the code at /token
  window.history.replaceState({}, "", "/");      // drop ?code=&state= from the URL
}

// Call an API behind the /verify-protected proxy.
export async function api(path: string, init: RequestInit = {}) {
  const user = await auth.getUser();
  if (!user || user.expired) return login();
  return fetch(`https://api.example.com${path}`, {
    ...init,
    headers: { ...init.headers, Authorization: `Bearer ${user.access_token}` },
  });
}
```

### React (`react-oidc-context`)

```tsx
import { AuthProvider, useAuth } from "react-oidc-context";

const config = {
  authority: "https://id.example.com",
  client_id: "my-spa",
  redirect_uri: "https://app.example.com/callback",
  scope: "openid profile email offline_access",
  onSigninCallback: () => window.history.replaceState({}, "", "/"),
};

export const Root = () => (
  <AuthProvider {...config}><App /></AuthProvider>
);

function App() {
  const auth = useAuth();
  if (auth.isLoading) return <p>Loading…</p>;
  if (!auth.isAuthenticated) return <button onClick={() => auth.signinRedirect()}>Sign in</button>;

  const load = () =>
    fetch("https://api.example.com/things", {
      headers: { Authorization: `Bearer ${auth.user!.access_token}` },
    });
  return <button onClick={load}>Hello {auth.user!.profile.preferred_username}</button>;
}
```

### Solid

Use the `UserManager` from the framework-independent example, and put the user in a signal:

```tsx
import { createSignal, onMount } from "solid-js";
import { auth, login } from "./auth";

const [user, setUser] = createSignal<Awaited<ReturnType<typeof auth.getUser>>>(null);

export function useUser() {
  onMount(async () => {
    setUser(await auth.getUser());
    auth.events.addUserLoaded(setUser);
    auth.events.addUserUnloaded(() => setUser(null));
  });
  return { user, login };
}
```

### Things to get right in any client

- **Where tokens live.** The libraries keep them in `sessionStorage` or in memory when configured so. A token in browser storage can be read by any script on the page, so keep the app free of third-party scripts and set a strict Content-Security-Policy. If that risk is not acceptable, use a backend that handles the code exchange and sets its own session cookie (see the oauth2-proxy and Grafana notes in [nginx.md](nginx.md)) instead of `/verify`.
- **Silent renewal.** Kapu issues refresh tokens only with `offline_access`, rotates them on each use, and revokes the whole family if an old one is replayed. Make sure the library does not use a refresh token twice in parallel (for instance from two tabs), or the second use looks like a replay and signs the user out.
- **Access tokens last 10 minutes.** Handle a `401` from the API by renewing and retrying once.
- **Do not send the ID token to APIs.** `/verify` rejects it. Use the access token.
- **Logout.** `auth.signoutRedirect()` sends the user to `/end_session`, which needs the `post_logout_redirect_uri` registered through the admin API. It ends Kapu's session and does not clear anything else the app stored.
