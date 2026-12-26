# 0x40 Cloud Documentation

Operational runbooks, architecture policies, resource sizing, troubleshooting FAQ, and CLI reference for **0x40 Cloud** (`v2.13.1`).

---

## Operational Runbooks

| Runbook | Topics Covered |
| --- | --- |
| [Backup & Restore](backup-and-restore.md) | Secret separation, online SQLite WAL (`.backup` via `su-exec` `PUID:PGID` + `0600` + in-container `integrity_check`) and PostgreSQL (`pg_dump -Fc`) backups, local/S3 ciphertext backup, AIO & multi-container restores, and post-restore verification |
| [External Reverse Proxy](reverse-proxy.md) | Running Single-Container AIO behind external **Caddy**, **Nginx**, or **Traefik v3** with unbuffered streaming, long upload/WebDAV timeouts, accurate forwarded headers, and `/metrics` + `/metrics/*` lockdown |
| [SSO (OIDC), ForwardAuth & Passkeys](sso-oidc-passkeys.md) | OIDC Discovery + PKCE (`S256`) + JWKS (`RS256/384/512`, `ES256/384/512`) for **Pocket ID**, **Authentik**, **Authelia**, and **Keycloak**; fail-closed `/32` ForwardAuth; FIDO2/WebAuthn Passkeys (`UV=1`) & step-up re-authentication (local password, OIDC `prompt=login&max_age=0` + `auth_time` `StepUpVerifiedAt`, and ForwardAuth onboarding-only semantics) |
| [Disaster Recovery, Key Rotation & Storage Migration](disaster-recovery.md) | Offline Post-Quantum recovery (`0x40 keygen` → CRIME/BREACH-safe `0X40RMV2` `_0x40/manifest.enc` + RFC 5869 `info`-bound PQ combiner `v2` → `0x40 rescue --s3`), zero-downtime O(1) `ENCRYPTION_KEY` rotation with auto-KEK rotation (`KEKID++`), immediate manifest sync after `RotateActiveKEK`, `S3_CHECKSUM_MODE`, and `0x40-migrate` `Local ↔ S3` SHA-256 verified migration |

---

## Resource Footprint (AIO vs. Multi-Container)

| Metric | Single-Container AIO (`docker-compose.aio.yml`) | Multi-Container Stack (`docker-compose.yml`) |
| --- | --- | --- |
| **Containers** | **1** (`0x40-cloud`: Go API + WebDAV + embedded SPA + SQLite WAL with concurrent readers on modern `modernc.org/sqlite` + in-memory cache) | **5** (`postgres:16-alpine`, `redis:7-alpine`, `backend`, `frontend` Nginx, `caddy:2.9-alpine`) |
| **Typical Idle RAM** | ~30–60 MiB | ~150–250 MiB combined across all 5 containers |
| **Default `mem_limit` Caps** | `AIO_MEM_LIMIT=1g` | `postgres` `1g`, `redis` `512m` (`REDIS_MAXMEMORY=256mb`, `noeviction`), `backend` `1g`, `frontend` `256m`, `caddy` `256m` (total cap `3 GiB`) |
| **Peak RAM Drivers** | Argon2id login hashes (`64 MiB` each, concurrency-bounded), thumbnail decode pool (`256 MiB` byte-weighted cap), adaptive Zstd buffer (`4 × 32 MiB` slots) | Same backend bounds plus PostgreSQL shared buffers (`DB_MAX_OPEN_CONNS=25`, `DB_MAX_IDLE_CONNS=10`) and Redis live lock/rate-limit keys (`REDIS_MAXMEMORY=256mb`) |
| **Minimum Recommended Host** | 1 vCPU, 512 MiB–1 GiB RAM | 2 vCPU, 2 GiB RAM |
| **Best Fit** | Personal / small family cloud, low-RAM VPS, or hosts already running an external reverse proxy | Multi-user instances, built-in automatic HTTPS (Caddy), PostgreSQL write concurrency, and Redis-coordinated distributed locks |

> **Upload Scratch Disk Space**: Every container enforces `read_only: true` with a bounded `64 MiB` `/tmp` `tmpfs`, while entrypoints route `TMPDIR` into `TEMP_UPLOAD_DIR` (`/data/tmp` in AIO; `upload_tmp` volume in Compose) and upload handlers immediately call `MultipartForm.RemoveAll()` on exit. Keep at least `2×` your largest expected concurrent upload free on that volume (default `MAX_UPLOAD_SIZE` is `5 GiB`).

---

## Troubleshooting FAQ

### CORS errors or `403` CSRF rejections on login / uploads (`ALLOWED_ORIGINS`)
- **Cause**: `ALLOWED_ORIGINS` does not match the exact browser origin (`scheme://host[:port]`, **no trailing slash**), or a multi-container `.env` (`ALLOWED_ORIGINS=http://localhost`) was copied into an AIO container (`http://localhost:8080`).
- **Fix**:
  1. Set `ALLOWED_ORIGINS` to the exact URL shown in the browser address bar (e.g., `ALLOWED_ORIGINS=https://cloud.example.com` or `http://localhost:8080` for local AIO).
  2. When terminating TLS at an external reverse proxy, ensure the proxy forwards `X-Forwarded-Proto: https` (and keep `COOKIE_SECURE=auto`) and verify `GIN_TRUSTED_PROXIES` includes your proxy's exact IP/CIDR.
  3. Recreate the container (`docker compose up -d`) so the updated environment variable takes effect.

### Passkey registration or login fails (`WEBAUTHN_RP_ID`, origin, `UV=1`, or step-up)
- **Cause**: WebAuthn requires HTTPS (or `localhost`), exact RP ID/origin alignment, authenticator User Verification (`UV=1`), and step-up re-authentication on registration/revocation.
- **Fix**:
  1. Set `WEBAUTHN_RP_ID` to the **bare domain only** (`cloud.example.com` — no `https://`, no port, no path) and set `WEBAUTHN_RP_ORIGINS=https://cloud.example.com` matching `ALLOWED_ORIGINS`.
  2. Ensure your security key has a FIDO2 PIN set (or your device has biometrics/PIN enabled); touch-only keys without `UV=1` are rejected fail-closed.
  3. Registering (`POST /api/auth/passkeys/register/begin`) or revoking (`POST /api/auth/passkeys/:id/revoke`, or `DELETE /api/auth/passkeys/:id` with a JSON body) a Passkey requires step-up re-authentication: `current_password` for local-password accounts (`has_local_password=true`), or a fresh 10-minute SSO step-up (`StepUpVerifiedAt` — enforced via `prompt=login&max_age=0` + fresh `auth_time` on OIDC, or initial 10-minute account onboarding only on header-only ForwardAuth; recurring ForwardAuth step-up requires setting a local password in **Settings → Profile & Password** or using OIDC) for passwordless accounts (`has_local_password=false`), plus a live TOTP or recovery backup code whenever 2FA is enabled.

### Container fails to start or backups hit `EACCES` (`PUID:PGID`)
- **Cause**: `backend/entrypoint.sh` and `backend/entrypoint-aio.sh` enforce canonical non-zero `PUID`/`PGID` values (`1..2147483647`, rejecting `0` and leading zeros), refuse symlinks on data paths, and drop privileges via `su-exec`.
- **Fix**:
  1. Ensure host bind mounts (`./backend/storage`, `./backups`, or `./data`) are real directories (not symlinks), mode `0700`, and owned by `${PUID:-1000}:${PGID:-1000}`:
     ```bash
     mkdir -p ./backend/storage && chmod 700 ./backend/storage
     sudo chown -R "${PUID:-1000}:${PGID:-1000}" ./backend/storage
     ```
  2. For AIO online SQLite backups via the Alpine `su-exec` helper container, ensure `./backups` is owned by `${PUID:-1000}:${PGID:-1000}` before launching the helper — see [Backup & Restore](backup-and-restore.md).

### Large uploads or WebDAV transfers fail with `413`, `502`, or `504` behind a reverse proxy
- **Cause**: Default reverse-proxy body limits (e.g., Nginx `1m`), disk buffering, short upstream timeouts (`60s`), or a lower `max_upload_size` persisted in database `system_settings`.
- **Fix**:
  1. Configure your reverse proxy for unbuffered streaming and `≥30m` read/write/send timeouts (`flush_interval -1` in Caddy; `client_max_body_size 0`, `proxy_request_buffering off`, `proxy_buffering off` in Nginx; `flushinterval=-1` + `ox40-long` transport in Traefik) — see [External Reverse Proxy](reverse-proxy.md).
  2. Check **Max Upload Size** in **Admin → Overview & Users → Cloud Settings** (once saved in the Admin Panel, `system_settings` overrides `MAX_UPLOAD_SIZE` in `.env` across restarts; values `<= 0` in `.env` fall back to `5 GiB`).
  3. Confirm free disk space on the `TEMP_UPLOAD_DIR` volume (`/data/tmp` in AIO; `upload_tmp` in Compose).

---

## Project Reference & Governance

- [Project Overview & Quick Start](../README.md) — single-container AIO, production Compose stack, S3 presets, architecture diagram, and upgrade notes.
- [Security Policy & Threat Model](../SECURITY.md) — `0X40V2` format, `HKDF-SHA256` subkey derivation (including encrypted S3 staging chunks `upload-chunk-staging-v1`), RFC 5869 `info`-bound Hybrid `X25519 + ML-KEM-768` KEM combiner `v2`, CRIME/BREACH-safe `0X40RMV2` rescue manifest, browser WASM SHA-384 SRI (with pure-TS fallback) vs. offline CLI threat boundary, CSP, container hardening, digest pinning, and vulnerability disclosure.
- [Configuration Reference (`.env.example`)](../.env.example) — annotated environment variables for Docker Compose and AIO (see also [backend/.env.example](../backend/.env.example) for local Go backend development).
- [Contributing Guide](../CONTRIBUTING.md) — Codebase Map, GitHub Flow, Conventional Commits, local development setup, and CI verification commands.
- [Changelog](../CHANGELOG.md) — release history and upgrading/breaking notes.
- [Code of Conduct](../CODE_OF_CONDUCT.md) — community guidelines and enforcement contacts.

---

## `0x40` CLI Quick Reference

All commands support global `--json` output and read `OX40_URL`, `OX40_TOKEN`, `OX40_PQ_KEY`, and `S3_*` / `AWS_*` environment variables.

| Command | Purpose |
| --- | --- |
| `printf '%s\n' "$OX40_TOKEN" \| 0x40 login --url <url> --token-stdin` | Save server URL and PAT (`0600`) without exposing the token in shell argv/history |
| `0x40 whoami` | Display authenticated user, server URL, quota usage, and storage backend |
| `0x40 ls [remote-path]` | List files and folders (defaults to `/`) |
| `0x40 mkdir <remote-path>` | Create a remote folder (nested paths supported) |
| `0x40 put <local-file \| -> [remote-path]` | Upload file or `stdin` (`-`) with SHA-256 dedup, chunked resume (`>5 MiB`), and optional `--share`, `--ttl`, `--burn`, `--limit`, `--password-stdin`, `--copy` |
| `0x40 get [--pq-key <key\|file> \| --key-stdin] <remote> [local \| -]` | Download a file (or decrypt a PQ E2EE `.0x40enc` file on the fly) |
| `0x40 rm <remote-path-or-uuid> [--folder]` | Move a file or folder to Trash |
| `0x40 share <remote> [--ttl 24h] [--limit N] [--burn] [--password-stdin] [--copy]` | Create a public share link and optionally copy the URL to the clipboard (requires `files:read` + `shares:write` PAT scopes) |
| `0x40 sync <local-dir> <remote-dir> [--delete] [--dry-run]` | One-way SHA-256 delta sync with `.0x40ignore`, local stat-cache, and `If-Match` `412` protection on `--delete` / superseded-copy cleanup |
| `0x40 bisync <local-dir> <remote-dir> [--watch] [--interval 5s] [--conflict keep-both\|local\|remote]` | Bidirectional SHA-256 sync with `If-Match` `412` conflict handling, incremental state persistence, paginated `GET /api/files` enumeration, lockfile, conflict copies, and watch mode |
| `0x40 versions <remote>` / `0x40 restore <remote> <version-id>` | List or restore Copy-on-Write historical file versions |
| `0x40 keygen --out <file> [--force]` | Generate an offline `X25519 + ML-KEM-768` recovery kit (`0600`; refuses to overwrite existing files without `--force`) |
| `0x40 decrypt (--key <key\|file> \| --key-stdin) --object-key <key> <in> <out>` | Decrypt a `.0x40enc` PQ Drop-Box file completely offline (`v2` & `v1` PQ combiner compatible) |
| `0x40 rescue (--source <dir> \| --s3 [s3-flags]) (--key <key\|file> \| --key-stdin) [--out <dir> \| --verify-only]` | Offline disaster recovery from local storage or S3 (`0X40RMV2` & legacy `v1` manifests; `--verify-only` exits non-zero if any object is missing or fails AEAD/SHA-256 verification) |
| `0x40 completion <bash\|zsh\|fish>` | Print shell autocompletion script |
