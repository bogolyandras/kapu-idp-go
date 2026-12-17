# Running behind nginx

kapu-idp-go speaks plain HTTP and leaves TLS, request-rate limiting and request size limits to a reverse proxy. The proxy sees real client addresses, rejects floods before they reach the app, and is the right place for all three. The app itself only limits failed logins (it needs the username, which a proxy cannot see).

This page has a recommended nginx configuration and the matching app settings. The configuration is a starting point, not a tested drop-in: check it with `nginx -t` and adjust names, paths and rates.

## App settings

```sh
KAPU_ADDR=127.0.0.1:8080            # only the proxy needs to reach the app
KAPU_ISSUER=https://id.example.com  # the public URL; must be https, no trailing slash
KAPU_TRUSTED_PROXIES=127.0.0.1      # the proxy's address (IPs or CIDR ranges, comma separated)
```

- `KAPU_ISSUER` must be the URL users and apps see. Because it is `https`, cookies get the `Secure` flag and the `__Host-` prefix. The app never derives the issuer from the `Host` header.
- `KAPU_TRUSTED_PROXIES` tells the app whose `X-Forwarded-For` header to believe. Without it the failed-login limiter sees only the proxy's address, so ten failed logins by anyone would block login for everyone. With it, the client address is taken from the header, but **only** when the connection comes from a listed proxy. A request that reaches the app directly cannot spoof its address. Use the address the app sees the proxy connect from: `127.0.0.1` for nginx on the same host, the container network range (for example `172.18.0.0/16`) in Docker. Ranges that would trust every address (`0.0.0.0/0`, `::/0`) are refused at startup.
- With several proxies in a chain, list all of them. The app reads `X-Forwarded-For` from the right, skips the trusted ones, and takes the first other address as the client.

## nginx configuration

```nginx
# In the http {} block.

# One bucket per client address. 10 MB holds roughly 160,000 addresses.
limit_req_zone $binary_remote_addr zone=kapu_oauth:10m rate=10r/s;
limit_req_zone $binary_remote_addr zone=kapu_login:10m rate=2r/s;
limit_req_zone $binary_remote_addr zone=kapu_admin:10m rate=10r/s;
limit_req_status 429;

upstream kapu {
    server 127.0.0.1:8080;
    keepalive 16;
}

server {
    listen 80;
    server_name id.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    http2 on;
    server_name id.example.com;

    ssl_certificate     /etc/ssl/id.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/id.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # Only add headers at server level: add_header in a location block would
    # drop these. The app sets its own security headers (CSP, nosniff, ...).
    add_header Strict-Transport-Security "max-age=63072000" always;

    # Every request body is a small form or JSON document.
    client_max_body_size 64k;
    client_body_timeout  10s;

    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    # Overwrite, do not append: nginx is the outermost proxy here, so whatever
    # the client sent in X-Forwarded-For is discarded. If another proxy or load
    # balancer sits in front of nginx, use $proxy_add_x_forwarded_for instead
    # and list that proxy in KAPU_TRUSTED_PROXIES.
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 15s;

    # Token and authorization endpoints. Responses are Cache-Control: no-store,
    # which nginx respects; no proxy_cache is configured on purpose.
    location ~ ^/(token|authorize|revoke|introspect|end_session)$ {
        limit_req zone=kapu_oauth burst=20 nodelay;
        proxy_pass http://kapu;
    }

    # Login. The app also counts failed attempts per client address and per
    # username (10 and 20 per 15 minutes); this stops floods of any request.
    location = /login {
        limit_req zone=kapu_login burst=10 nodelay;
        proxy_pass http://kapu;
    }

    # Admin API, if it is served on the main listener (no KAPU_ADMIN_ADDR).
    # Restrict it to the networks the admin app and Terraform run from.
    location /admin/api/ {
        # allow 203.0.113.0/24;
        # deny  all;
        limit_req zone=kapu_admin burst=20 nodelay;
        proxy_pass http://kapu;
    }

    # Everything else: discovery, JWKS, userinfo, health, the home page.
    location / {
        proxy_pass http://kapu;
    }
}
```

## Notes

- **Rates.** The numbers are generous for a small deployment. A browser sign-in makes a handful of requests, and a resource server that introspects every call (`/introspect`) can need more: give it its own `location` and zone, or exempt your internal network. Raise `burst` before raising `rate` if legitimate clients see `429`.
- **`/introspect`.** It requires client authentication, but there is no reason to expose it to the internet if only your own resource servers call it. Restrict it with `allow` and `deny` as shown for the admin API, or serve it on an internal-only `server` block.
- **Separate admin listener.** With `KAPU_ADMIN_ADDR=127.0.0.1:9090` the admin API is not served on the main listener at all. Point a second `upstream` and a `location /admin/api/` at that address, and drop the admin location from the public `server` block if the API should only be reachable from inside. The tokens and their audience (`<issuer>/admin/api`) are the same either way.
- **CORS** is handled by the app, based on each client's registered redirect URIs. Do not add `Access-Control-*` headers in nginx.
- **Health checks** can use `GET /health` (200 when the database is reachable, 503 otherwise).
- **Caching.** Discovery and JWKS send their own `Cache-Control` (1 hour and 5 minutes). Leave caching to clients rather than enabling `proxy_cache`; a cached JWKS would delay key rotation.
- **Logs.** The app never logs tokens, codes or secrets, but nginx access logs record request lines. All sensitive parameters here are sent in POST bodies or are single-use, but if you add `$request_body` to a log format, remove it again.
