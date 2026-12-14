<div align="center">
  <img src="frontend/logo/logo.svg" width="96" height="96" alt="0x40 Cloud" />
  <h1>0x40 Cloud</h1>
  <p>Self-hosted personal file storage and encrypted S3 gateway written in Go and React.</p>

  <p>
    <a href="https://github.com/Dreamer0iQ/0x40-cloud/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Dreamer0iQ/0x40-cloud/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
    <a href="https://github.com/Dreamer0iQ/0x40-cloud/releases/latest"><img src="https://img.shields.io/github/v/release/Dreamer0iQ/0x40-cloud?style=flat-square&logo=github&label=Release" alt="Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22C55E?style=flat-square" alt="License: MIT" /></a>
    <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26" /></a>
    <a href="https://github.com/Dreamer0iQ/0x40-cloud/pkgs/container/0x40-cloud%2Fbackend"><img src="https://img.shields.io/badge/Arch-amd64%20%7C%20arm64-2496ED?style=flat-square&logo=docker&logoColor=white" alt="amd64 | arm64" /></a>
  </p>
</div>

---

0x40 Cloud encrypts files before writing them to local disk or S3-compatible object storage. It can run as a single container with SQLite WAL and an embedded web UI, or as a multi-service stack with PostgreSQL, Redis, and Caddy.

<div align="center">
  <img src="docs/screenshots/demo.gif" alt="0x40 Cloud interface overview" width="900" />
</div>

<details>
<summary>Screenshots</summary>
<br />

| File explorer & inspector | Public folder gallery |
| :---: | :---: |
| ![File explorer and inspector](docs/screenshots/explorer-inspector.png) | ![Public folder gallery](docs/screenshots/public-gallery.png) |

| Audit log | Encrypted Drop-Box |
| :---: | :---: |
| ![Audit log](docs/screenshots/audit-log.png) | ![Encrypted Drop-Box](docs/screenshots/dropbox-pq.png) |

| Dashboard | Cryptography & maintenance |
| :---: | :---: |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Cryptography and maintenance](docs/screenshots/admin-crypto.png) |

</details>

---

## Features

- **Storage & encryption**: Local disk or S3-compatible backends (AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud, Selectel). Files are encrypted with per-object AES-256-GCM keys in 64 KiB chunks (`0X40V2`), automatic adaptive Zstd compression before encryption (for compressible files in `[1 KiB, 32 MiB]` shrinking by ≥10%, bounded to 4 concurrent compression slots with O(1) streaming fallback), HTTP Range (`206`) seeking, 128B header LRU caching, pre-upload SHA-256 deduplication, and S3 batch `DeleteObjects`.
- **Client-side cryptography (WASM)**: `backend/internal/crypto` compiles to WebAssembly (`0x40-crypto.wasm`, running in a bundled Vite module Web Worker with build-time SHA-384 SRI) for browser-side `X25519 + ML-KEM-768` Drop-Box encryption (`≤100 MiB`), in-browser decryption of `.0x40enc` files, local recovery key generation, and Zero-Knowledge share links where the decryption key stays in the URL `#key=` fragment.
- **File management**: List and grid views, column sorting, keyboard navigation, context menus, slide-over file inspector, move/copy modal, inline text/Markdown editor with copy-on-write version history, operator search (`type:`, `>10mb`, `is:e2ee`, `is:starred`, `in:`), SHA-256 duplicate finder, recursive folder uploads, and trash retention with background garbage collection.
- **Media**: Pure-Go JPEG EXIF parsing (capture time, camera make/model, dimensions, GPS, orientation auto-rotate), cursor-paginated photo and video timeline, lightbox with EXIF drawer, and multi-select batch actions.
- **Sharing & file requests**: Password-protected, expiring, download-limited, and burn-after-read links; public folder photo galleries with sender notes and OpenGraph tags; write-only Drop-Boxes with signed delivery receipts; optional Webhook (HMAC-SHA256), ntfy, and Telegram notifications.
- **Auth & access**: Argon2id password hashing, TOTP 2FA with backup codes, WebAuthn Passkeys (`UV=1`), mandatory step-up re-authentication (`current_password` for local-password accounts, or a fresh 10-minute SSO sign-in for passwordless OIDC/ForwardAuth accounts working end-to-end across both API and Web UI `Settings` and `Admin` tabs, plus live TOTP/backup code when 2FA is enabled) across 2FA setup/disable, setting/changing a local password, Passkey registration/revocation, PAT creation, and high-privilege admin/crypto-admin actions (including live destructive Janitor runs), per-account login throttling & IPv6 `/64` rate limiting (API/auth, WebDAV auth, OpenGraph crawlers), OIDC (Discovery + PKCE `S256` + JWKS `RS256/384/512` & `ES256/384/512` for Pocket ID, Authentik, Authelia, Keycloak), fail-closed reverse-proxy ForwardAuth, scoped Personal Access Tokens (`0x40_pat_*`), WebDAV (`/dav/`), and an append-only `HMAC-SHA256` hash-chained audit log.
- **Deployment & CLI**: Single-container all-in-one mode (SQLite WAL + in-memory cache + embedded SPA + first-run setup wizard) or Docker Compose with PostgreSQL 16, Redis 7 (`noeviction`), and Caddy 2.9. Includes a static Go CLI (`0x40`) with two-way sync (`bisync --watch`) and offline S3 recovery (`rescue --s3`).

---

## Scope & Trade-offs

- **Single-node personal cloud, not a groupware suite**: Designed for fast, low-footprint personal file storage, encrypted S3 proxying, and sharing — not collaborative document editing, calendars, or contacts like Nextcloud.
- **Browser WASM `100 MiB` cap & PQ Drop-Box fallback**: Browser WASM handles client-side PQ Drop-Box sealing, `#key=` Zero-Knowledge shares, and in-browser decryption (`.0x40enc` files and `#key=` shares) up to `100 MiB` in memory. For PQ Drop-Box files `> 100 MiB`, the browser **never silently falls back** — it prompts for explicit sender confirmation before falling back to server-side PQ encapsulation over TLS. The `0x40` CLI provides offline PQ `keygen`, `get --pq-key`, `decrypt`, and `rescue` (plus streaming server-encrypted `put`/`sync`/`bisync` with no browser RAM cap).
- **Server-managed vs. offline-key files**: Standard uploaded files are encrypted at rest with server-managed KEKs so web previews, thumbnails, search, and WebDAV work directly (protecting against leaked disks or S3 buckets). Offline-key PQ Drop-Boxes (`FlagE2EE`) and `_0x40/manifest.enc` recovery kits keep private keys strictly off the server.
- **Host TUI scope**: The interactive `0x40-cloud` management TUI manages multi-container Compose stacks (`docker-compose.yml` + `.env`); single-container AIO deployments are configured directly via environment variables in `docker-compose.aio.yml` (or a co-located `.env`).

---

## Quick Start

### Option 1: Single container (SQLite + embedded UI)

Starts the API, web UI, WebDAV, SQLite WAL database, and in-memory cache in one container bound to `127.0.0.1:8080` by default (put a TLS reverse proxy in front for remote access — see [docs/reverse-proxy.md](docs/reverse-proxy.md)). Auto-generated secrets are persisted in `/data/.0x40-secrets.env` (`chmod 600`) when not supplied via environment variables.

One-command launch:

```bash
curl -O https://raw.githubusercontent.com/Dreamer0iQ/0x40-cloud/v2.12.0/docker-compose.aio.yml
docker compose -f docker-compose.aio.yml up -d
```

Or from a local clone:

```bash
git clone https://github.com/Dreamer0iQ/0x40-cloud.git
cd 0x40-cloud
docker compose -f docker-compose.aio.yml up -d
```

Open `http://localhost:8080` to create the initial administrator account via `/setup`.

### Option 2: Production stack (Caddy + PostgreSQL + Redis)

Interactive installer (configures `.env`, generates secrets, sets up domain/HTTPS and local or S3 storage — pass `--offline` to skip outbound public IP lookup on air-gapped or LAN hosts):

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Dreamer0iQ/0x40-cloud/v2.12.0/install.sh)
# Air-gapped / LAN install (skips public IP lookup):
# bash <(curl -Ls https://raw.githubusercontent.com/Dreamer0iQ/0x40-cloud/v2.12.0/install.sh) --offline
```

Or configure manually:

```bash
git clone https://github.com/Dreamer0iQ/0x40-cloud.git
cd 0x40-cloud
cp .env.example .env
chmod 600 .env
# Edit .env: set DOMAIN, ALLOWED_ORIGINS, ENCRYPTION_KEY, JWT_SECRET, DB_PASSWORD, REDIS_PASSWORD
#   ENCRYPTION_KEY: openssl rand -hex 32
#   JWT_SECRET:     openssl rand -base64 48
nano .env

mkdir -p ./backend/storage
chmod 700 ./backend/storage
sudo chown -R "${PUID:-1000}:${PGID:-1000}" ./backend/storage

docker compose up -d
```

`docker-compose.yml` uses `IMAGE_TAG=v2.12.0` by default. Pin any release tag in `.env`, or set `IMAGE_TAG=edge` for `main`.

### Local development

Builds backend and frontend from local source and exposes PostgreSQL, Redis, and the backend on `127.0.0.1` only:

```bash
cp .env.example .env
# Fill in DB_PASSWORD, REDIS_PASSWORD, JWT_SECRET, and ENCRYPTION_KEY in .env
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d
```

---

## S3 Storage Configuration

Set `STORAGE_BACKEND=s3` in `.env` (or configure it through `0x40-cloud`):

| Provider | `S3_ENDPOINT` | `S3_REGION` | `S3_USE_PATH_STYLE` |
| --- | --- | --- | --- |
| AWS S3 | *(empty)* | `us-east-1` | `false` |
| Cloudflare R2 | `https://<ACCOUNT_ID>.r2.cloudflarestorage.com` | `auto` | `false` |
| MinIO | `http://minio:9000` | `us-east-1` | `true` |
| Backblaze B2 | `https://s3.<REGION>.backblazeb2.com` | `<REGION>` | `false` |
| Yandex Cloud | `https://storage.yandexcloud.net` | `ru-central1` | `false` |
| Selectel | `https://s3.ru-1.storage.selcloud.ru` | `ru-1` | `false` |

Objects are encrypted before upload and stored under opaque keys (`users/<uid>/<uuid>.enc`). Filenames, folder paths, and plaintext contents are not sent to the object store.

---

## Security & Cryptography

Full threat model, binary header layout, HKDF key separation, and vulnerability reporting instructions are documented in [SECURITY.md](SECURITY.md).

| Component | Implementation |
| --- | --- |
| Transport | TLS 1.3 via Caddy 2.9 (`X25519MLKEM768` dependent on proxy TLS/Go runtime) or external TLS reverse proxy, HSTS, first-party CSP with self-hosted fonts |
| At-rest encryption | `0X40V2` envelope format: random 256-bit DEK per file, AES-256-GCM 64 KiB chunks, full-header AAD, `HKDF-SHA256` subkeys, O(1) KEK epoch rotation |
| Client-side E2EE | `X25519 + ML-KEM-768` (Go stdlib `crypto/mlkem`) compiled to `0x40-crypto.wasm` (bundled Vite module Web Worker + build-time SHA-384 SRI) for Drop-Box uploads (`≤100 MiB`), `.0x40enc` decryption, and `#key=` shares |
| Passwords & tokens | Argon2id (`m=65536, t=3, p=1`), transparent bcrypt upgrade on login, `HMAC-SHA256` hashed PATs and 2FA backup codes |
| Offline recovery | Encrypted catalog and KEKs sealed in `_0x40/manifest.enc`; recoverable via `0x40 rescue` without a running server or database |
| Audit log | Append-only `audit_logs` table with canonical JSON `HMAC-SHA256` hash chaining (`GET /api/admin/audit/verify`, `REPEATABLE READ` verification) |

---

## CLI (`0x40`) & WebDAV

Create a scoped Personal Access Token (`0x40_pat_*`) under **Settings → API & WebDAV**.

### WebDAV

Mount `https://<your-domain>/dav/` in macOS Finder, Windows Explorer, Linux file managers, Obsidian, or `rclone` using your username/email and a token with `dav:read` or `dav:write` scope. Account passwords are not accepted on `/dav/`.

### CLI

Prebuilt binaries for Linux, macOS, and Windows are attached to [GitHub Releases](https://github.com/Dreamer0iQ/0x40-cloud/releases).

```bash
# Save server URL and PAT (mode 0600, passing token via stdin to keep it out of shell argv/history)
printf '%s\n' "$OX40_TOKEN" | 0x40 login --url https://cloud.example.com --token-stdin

# Upload stdin into encrypted storage and copy a 1h burn-after-read link
pg_dump mydb | 0x40 put - /backups/mydb.sql --share --ttl 1h --burn --copy

# Two-way sync with .0x40ignore, local stat-cache, and watch mode
0x40 bisync ./Documents /Documents --watch --interval 5s

# Generate an offline X25519 + ML-KEM-768 recovery keypair locally
0x40 keygen --out recovery-kit.txt

# Offline disaster recovery directly from S3 (no server or database required)
# Pass credentials via S3_ACCESS_KEY/S3_SECRET_KEY (or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)
S3_ACCESS_KEY=... S3_SECRET_KEY=... \
  0x40 rescue --s3 --s3-bucket my-bucket --key recovery-kit.txt --out ./restored

# Migrate raw ciphertext between local disk and S3 without ENCRYPTION_KEY
docker compose exec --user 1000:1000 backend ./0x40-migrate --direction local-to-s3 --dry-run

# Shell completion (bash, zsh, fish) and JSON output
0x40 completion zsh > ~/.zsh/completions/_0x40
0x40 ls / --json
```

---

## Architecture

```mermaid
flowchart LR
    Client["Browser / 0x40 CLI / WebDAV"] -->|"HTTPS :443"| Caddy["Caddy 2.9"]
    Caddy -->|"/*"| Frontend["React SPA (Nginx :8080)"]
    Caddy -->|"/api/*, /dav/*, /health, /readyz"| Backend["Go API + WebDAV (:8080)"]
    Caddy -->|"/share/*, /drop/* (@og_crawler)"| Backend
    Backend --> DB["PostgreSQL 16 or SQLite WAL"]
    Backend --> Cache["Redis 7 or In-Memory"]
    Backend -->|"0X40V2 Ciphertext"| Storage["Local Disk or S3"]
```

*Single-container All-in-One (`docker-compose.aio.yml`) skips Caddy and Nginx: the Go binary serves the embedded SPA (`-tags embedspa`), API, WebDAV, and OpenGraph tags directly on `127.0.0.1:8080` using SQLite WAL and an in-memory cache.*

Repository layout:

- [backend/](backend) — Go 1.26 API server, WebDAV gateway, `0X40V2` crypto, `cmd/wasm-crypto`, `cmd/migrate`, and optional `-tags embedspa` single-binary mode.
- [frontend/vite-project/](frontend/vite-project) — React 19 + TypeScript + Vite SPA with self-hosted Inter and JetBrains Mono fonts.
- [cli/](cli) — `0x40` command-line client (`put`, `get`, `ls`, `share`, `sync`, `bisync`, `versions`, `decrypt`, `rescue`, `completion`).
- [management/](management) — Interactive `0x40-cloud` host management TUI.
- [Caddyfile](Caddyfile), [docker-compose.yml](docker-compose.yml), [docker-compose.aio.yml](docker-compose.aio.yml), [Dockerfile.aio](Dockerfile.aio) — deployment configs.

---

## Operations

- **Probes**: `GET /health` (liveness) and `GET /readyz` (checks database, storage backend, and Redis/cache).
- **Metrics**: `GET /metrics` exposes `ox40_*` Prometheus text metrics (when `METRICS_TOKEN` is set, `Authorization: Bearer <METRICS_TOKEN>` is strictly required even from loopback/RFC1918; when unset, access is restricted to loopback/RFC1918 peer addresses).
- **Runtime settings precedence**: The First-Run Setup Wizard (`/setup`) persists `disable_registration` and `default_storage_limit` into `system_settings`; the remaining runtime policy fields (`max_upload_size`, `trash_retention_days`, `max_versions_per_file`) override `.env` across restarts once saved in **Admin → Overview & Users → Cloud Settings**.
- **Host TUI**: `0x40-cloud` manages stack status, storage presets, domain/HTTPS, registration lock, quotas, and secret rotation on the host.

### Upgrading from `v2.6.x` – `v2.11.x`

Before updating `IMAGE_TAG=v2.12.0`, review the **Upgrading / Breaking Notes** in [CHANGELOG.md](CHANGELOG.md). Key behavioral changes since `v2.6.x`:
- `DISABLE_REGISTRATION=true` and `OIDC_AUTO_LINK_BY_EMAIL=false` default fail-closed (set `DISABLE_REGISTRATION` explicitly in `.env` or **Admin → Overview & Users → Cloud Settings**, and `OIDC_AUTO_LINK_BY_EMAIL` in `.env`, if you intentionally rely on open registration or email-based OIDC linking).
- Multi-container Compose uses two-tier networks (`0x40-edge` + internal-only `0x40-internal`), forwards `DB_MAX_OPEN_CONNS=25` / `DB_MAX_IDLE_CONNS=10`, and runs Redis with `maxmemory-policy noeviction` (`REDIS_MAXMEMORY=256mb` default); update any custom Compose override referencing the legacy `0x40-network`.
- Step-up re-authentication (`current_password` for local-password accounts, or a fresh 10-minute SSO sign-in for passwordless OIDC/ForwardAuth accounts working end-to-end across both API and Web UI `Settings → Security & 2FA`, `Settings → API & WebDAV`, `Settings → Password`, and `Admin` tabs, plus a live TOTP/backup code whenever 2FA is enabled) is enforced on 2FA setup/disable (`POST /api/auth/2fa/setup`, `POST /api/auth/2fa/disable` accepting `{ password, code }` or `{ current_password, totp_code }` with password omitted for `has_local_password=false`), setting or changing a local password (`POST /api/auth/change-password`), Passkey registration/revocation (`POST /api/auth/passkeys/register/begin`, `POST /api/auth/passkeys/:id/revoke`, and JSON-body `DELETE /api/auth/passkeys/:id` — no plaintext password headers), PAT creation (`POST /api/auth/tokens`), and high-privilege admin/crypto-admin actions (`PUT /api/admin/crypto/pq-recovery/public-key`, `POST /api/admin/crypto/manifest/sync`, `POST /api/admin/crypto/rotate-kek`, live destructive `POST /api/admin/maintenance/janitor` with `dry_run: false` under step-up + `authLimiter` while read-only `dry_run: true` remains instant, `PATCH/DELETE /api/admin/users/:id`, `POST /api/admin/users/:id/delete`, `PATCH /api/admin/settings`; `POST /api/admin/notifications/test` is also guarded by `authLimiter`).
- Burn-After-Read shares enforce atomic pre-first-byte burn, fail closed before byte 1 on database errors, use strict pre-expiry `deadlineTimer` Redis lease fencing (matching Janitor, upload completion, and manifest sync), and fail closed (`503`) on Redis outages. SPA Content-Security-Policy uses `frame-src 'self'` (without `blob:`).
- Drop-Box receipts use canonical JSON HMAC framing (`dropbox-receipt-v2`); verifying legacy pipe-delimited receipts issued before `v2.10.0` — **both** `v2.7.0–v2.9.0` 12-field pipe-delimited `dropbox-receipt-v2:` receipts and pre-`v2.7` (`v2.6.0–v2.6.3`) 9-field pipe-delimited `dropbox-receipt-v1:` receipts — is disabled by default (`false`) and requires explicit opt-in via `DROPBOX_ALLOW_LEGACY_V1_RECEIPTS=true`. `MAX_UPLOAD_SIZE <= 0` falls back safely to `5 GiB`.
- CLI guardrails: `0x40 rescue --verify-only` exits non-zero on missing or corrupted objects, and `0x40 keygen --out` refuses to overwrite existing files without `--force`.

---

## Documentation

Browse the full [Documentation Index](docs/README.md) (including [Resource Footprint (AIO vs. Multi-Container)](docs/README.md#resource-footprint-aio-vs-multi-container), [Troubleshooting FAQ](docs/README.md#troubleshooting-faq), and CLI quick reference) or jump straight to an operational runbook:
- [Backup & Restore](docs/backup-and-restore.md) — secret separation, online SQLite WAL & PostgreSQL backups, local/S3 sync, and restore verification.
- [External Reverse Proxy](docs/reverse-proxy.md) — running AIO behind external Caddy, Nginx, or Traefik with streaming and WebDAV support.
- [SSO (OIDC), ForwardAuth & Passkeys](docs/sso-oidc-passkeys.md) — Pocket ID, Authentik, Authelia, Keycloak, `/32` ForwardAuth, and `UV=1` Passkeys.
- [Disaster Recovery, Key Rotation & Storage Migration](docs/disaster-recovery.md) — offline `0x40 rescue`, O(1) `ENCRYPTION_KEY` rotation, and `0x40-migrate`.

Project governance & policy:
- **Security**: [SECURITY.md](SECURITY.md)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **License**: [MIT](LICENSE)
