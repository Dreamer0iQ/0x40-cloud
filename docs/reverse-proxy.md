# External Reverse Proxy Setup (Caddy, Nginx, Traefik)

The single-container All-in-One deployment (`docker-compose.aio.yml`) binds strictly to `127.0.0.1:8080` by default and serves plain HTTP so you can terminate TLS 1.3 cleanly at an existing reverse proxy (**Caddy**, **Nginx**, or **Traefik**).

> Always terminate **HTTPS** in front of 0x40 Cloud for any non-localhost deployment. HTTPS is required for TLS confidentiality, `Secure` auth cookies, FIDO2/WebAuthn Passkeys, and native browser `crypto.subtle` (while runtime SHA-384 SRI verification of `0x40-crypto.wasm` still runs via a pure-TypeScript fallback if `crypto.subtle` is unavailable over plain HTTP).

---

## 1. Required 0x40 Cloud Environment Variables

Configure these variables in `docker-compose.aio.yml` (or your `.env` file):

```env
# Keep AIO bound to host loopback when the proxy runs on the host (default).
# If your proxy runs in another container on a shared Docker network, remove `ports:`
# entirely and proxy to `http://0x40-cloud:8080` over that internal network.
BIND_ADDR=127.0.0.1
PORT=8080

# Exact public origin (scheme + host, NO trailing slash).
# Required for CORS, Sec-Fetch-Site checks, dynamic OpenGraph og:url, and Passkeys.
ALLOWED_ORIGINS=https://cloud.example.com

# Sets Secure on auth/share cookies whenever X-Forwarded-Proto: https is present.
# Set to `true` to refuse non-HTTPS cookies unconditionally.
COOKIE_SECURE=auto

# CIDRs trusted by Gin for client IP extraction (X-Forwarded-For / rate limiting).
# Default for AIO is loopback only:
GIN_TRUSTED_PROXIES=127.0.0.1/8,::1/128
# If your reverse proxy connects over a Docker network, set ONLY the proxy's
# exact container IP/32 or dedicated proxy subnet (never 0.0.0.0/0).
```

> **Note:** `GIN_TRUSTED_PROXIES` controls real client IP logging and rate limiting. It is completely separate from ForwardAuth (`TRUSTED_PROXY_CIDRS` — see [docs/sso-oidc-passkeys.md](sso-oidc-passkeys.md)).

---

## 2. Proxy Requirements (All Reverse Proxies)

Every reverse proxy sitting in front of 0x40 Cloud must satisfy five requirements:

1. **Large uploads**: Disable proxy body-size caps (or set higher than `MAX_UPLOAD_SIZE`, default `5 GiB`) so direct and chunked uploads succeed.
2. **Unbuffered streaming**: Disable request and response buffering (`flush_interval -1` in Caddy; `proxy_request_buffering off` and `proxy_buffering off` in Nginx) so multi-GB uploads, HTTP `Range 206` video seeks, ZIP exports, and WebDAV transfers run in constant memory.
3. **Long upstream timeouts**: Set read/write/send timeouts to at least `30m` for large uploads and WebDAV transfers.
4. **Accurate forwarded headers**: Set `Host`, `X-Real-IP`, `X-Forwarded-For`, and overwrite `X-Forwarded-Proto` with the real client scheme (`https`) so `COOKIE_SECURE=auto` works and clients cannot spoof headers.
5. **Keep `/metrics` private**: Block both `/metrics` and `/metrics/*` at the external proxy (or require a strong `METRICS_TOKEN` Bearer secret if you intentionally scrape it externally).

---

## 3. Caddy (External Instance)

Add this site block to your host's `Caddyfile` (Caddy automatically sets `X-Forwarded-For` and `X-Forwarded-Proto` and enables TLS 1.3 + HTTP/3):

```caddyfile
cloud.example.com {
	# Match or exceed MAX_UPLOAD_SIZE (default 5 GiB)
	request_body {
		max_size 6GB
	}

	# Keep Prometheus /metrics internal-only (block trailing-slash / subpath variants too)
	@metrics path /metrics /metrics/*
	respond @metrics 404

	# Enable HSTS over HTTPS
	header Strict-Transport-Security "max-age=31536000; includeSubDomains"

	reverse_proxy 127.0.0.1:8080 {
		# Disable buffering for streaming uploads, downloads, Range 206 & WebDAV
		flush_interval -1
		transport http {
			dial_timeout 30s
			response_header_timeout 10m
			read_timeout 30m
			write_timeout 30m
		}
	}
}
```

*(Note: AIO's embedded SPA server already emits the exact Content-Security-Policy, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Permissions-Policy` headers, so you do not need to duplicate CSP in your external Caddyfile.)*

---

## 4. Nginx

Place this in `/etc/nginx/sites-available/0x40-cloud.conf` (replace TLS certificate paths with your Certbot/ACME paths):

```nginx
server {
    listen 80;
    listen [::]:80;
    server_name cloud.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    listen [::]:443 ssl;
    http2 on;
    server_name cloud.example.com;

    ssl_certificate     /etc/letsencrypt/live/cloud.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/cloud.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    # Allow arbitrarily large uploads (backend enforces MAX_UPLOAD_SIZE)
    client_max_body_size 0;

    # Block external access to Prometheus metrics (/metrics and /metrics/*)
    location = /metrics {
        return 404;
    }
    location ^~ /metrics/ {
        return 404;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        # Stream uploads, downloads, Range 206, and WebDAV without buffering to proxy disk
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_max_temp_file_size 0;

        # Long timeouts for multi-GB transfers & WebDAV
        proxy_connect_timeout 30s;
        proxy_send_timeout    1800s;
        proxy_read_timeout    1800s;
        send_timeout          1800s;

        # Preserve host, scheme, and real client IP
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Connection        "";
    }
}
```

Reload Nginx after testing syntax:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

---

## 5. Traefik (v3)

### Option A: Docker Labels (Standalone — Traefik & 0x40 AIO on a shared `proxy` network)

Remove `ports:` from `docker-compose.aio.yml`, attach `0x40-cloud` to your external `proxy` network, set `GIN_TRUSTED_PROXIES=<traefik-container-ip>/32`, and add these labels. This configuration works standalone with Traefik's Docker provider without any additional file provider config:

```yaml
services:
  0x40-cloud:
    image: ghcr.io/dreamer0iq/0x40-cloud/aio:v2.13.1 # Optional: append @sha256:... from image-digests.env
    # No host ports needed when attached to Traefik's Docker network
    environment:
      - ALLOWED_ORIGINS=https://cloud.example.com
      - COOKIE_SECURE=auto
      - GIN_TRUSTED_PROXIES=172.20.0.2/32 # Replace with your Traefik container IP
    networks:
      - proxy
    labels:
      - "traefik.enable=true"
      - "traefik.docker.network=proxy"
      # Exclude /metrics and /metrics/* from the public router
      - "traefik.http.routers.ox40.rule=Host(`cloud.example.com`) && !Path(`/metrics`) && !PathPrefix(`/metrics/`)"
      - "traefik.http.routers.ox40.entrypoints=websecure"
      - "traefik.http.routers.ox40.tls.certresolver=letsencrypt"
      - "traefik.http.routers.ox40.middlewares=ox40-hsts"
      - "traefik.http.middlewares.ox40-hsts.headers.stsSeconds=31536000"
      - "traefik.http.middlewares.ox40-hsts.headers.stsIncludeSubdomains=true"
      - "traefik.http.services.ox40.loadbalancer.server.port=8080"
      - "traefik.http.services.ox40.loadbalancer.passhostheader=true"
      - "traefik.http.services.ox40.loadbalancer.responseforwarding.flushinterval=-1"
```

### Optional Companion: Dynamic File Provider (`ox40-long` 30-Minute Streaming Transport)

For multi-GB uploads and long-running WebDAV transfers that exceed Traefik's default forwarding timeouts, enable Traefik's file provider (`--providers.file.directory=...`) and define a reusable `ox40-long` transport in a dynamic YAML file (for example, `dynamic/ox40-transport.yml`):

```yaml
http:
  serversTransports:
    ox40-long:
      forwardingTimeouts:
        dialTimeout: 30s
        responseHeaderTimeout: 10m
        idleConnTimeout: 30m
```

Once Traefik loads that dynamic file, add this single label under `0x40-cloud.labels` in Option A above:

```yaml
      - "traefik.http.services.ox40.loadbalancer.serversTransport=ox40-long@file"
```

*(Do not add the `serversTransport=ox40-long@file` label until Traefik's file provider is configured and serving `ox40-long`, otherwise Traefik will reject the service definition.)*

---

## 6. Verification Checklist

Run these checks from an external client once your reverse proxy is live:

```bash
# 1. Liveness & deep readiness probes return 200 OK
curl -fsS https://cloud.example.com/health && echo
curl -fsS https://cloud.example.com/readyz && echo

# 2. /metrics and /metrics/ are NOT publicly reachable (expect 404 or 403)
curl -s -o /dev/null -w "%{http_code}\n" https://cloud.example.com/metrics
curl -s -o /dev/null -w "%{http_code}\n" https://cloud.example.com/metrics/

# 3. HSTS and security headers are present
curl -fsSI https://cloud.example.com/ | grep -iE 'strict-transport-security|content-security-policy|x-frame-options'

# 4. WebDAV endpoint is routed properly (expect 401 Unauthorized without PAT)
curl -s -o /dev/null -w "%{http_code}\n" -X OPTIONS https://cloud.example.com/dav/
```

Also log in via the web UI and verify in browser DevTools → **Application → Cookies** that the auth cookie carries `HttpOnly`, `Secure`, and `SameSite`, and check **Admin → Audit Log** to confirm your real client IP (not `127.0.0.1` or the proxy container IP) is recorded.
