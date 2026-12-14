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

- **Storage & encryption**: Local disk or S3-compatible backends (AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud, Selectel). Files are encrypted with per-object AES-256-GCM keys in 64 KiB chunks (`0X40V2`), optional adaptive Zstd compression before encryption, HTTP Range (`206`) seeking, 128B header LRU caching, pre-upload SHA-256 deduplication, and S3 batch `DeleteObjects`.
- **Client-side cryptography (WASM)**: `backend/internal/crypto` compiles to WebAssembly (`0x40-crypto.wasm`) for browser-side `X25519 + ML-KEM-768` Drop-Box encryption, in-browser decryption of `.0x40enc` files, local recovery key generation, and Zero-Knowledge share links where the decryption key stays in the URL `#key=` fragment.
- **File management**: List and grid views, column sorting, keyboard navigation, context menus, slide-over file inspector, move/copy modal, inline text/Markdown editor with copy-on-write version history, operator search (`type:`, `>10mb`, `is:e2ee`, `is:starred`, `in:`), SHA-256 duplicate finder, recursive folder uploads, and trash retention with background garbage collection.
- **Media**: Pure-Go JPEG EXIF parsing (capture time, camera make/model, dimensions, GPS, orientation auto-rotate), cursor-paginated photo and video timeline, lightbox with EXIF drawer, and multi-select batch actions.
- **Sharing & file requests**: Password-protected, expiring, download-limited, and burn-after-read links; public folder photo galleries with sender notes and OpenGraph tags; write-only Drop-Boxes with signed delivery receipts; optional Webhook (HMAC-SHA256), ntfy, and Telegram notifications.
- **Auth & access**: Argon2id password hashing, TOTP 2FA with backup codes, WebAuthn Passkeys, OIDC (Discovery + PKCE + JWKS for Pocket ID, Authentik, Authelia, Keycloak), fail-closed reverse-proxy ForwardAuth, scoped Personal Access Tokens (`0x40_pat_*`), WebDAV (`/dav/`), and an append-only SHA-256 hash-chained audit log.
- **Deployment & CLI**: Single-container all-in-one mode (SQLite WAL + in-memory cache + embedded SPA + first-run setup wizard) or Docker Compose with PostgreSQL 16, Redis 7, and Caddy 2.9. Includes a static Go CLI (`0x40`) with two-way sync (`bisync --watch`) and offline S3 recovery (`rescue --s3`).

---

## Quick Start

### Option 1: Single container (SQLite + embedded UI)

Starts the API, web UI, WebDAV, SQLite WAL database, and in-memory cache in one container bound to `127.0.0.1:8080` by default (set `BIND_ADDR=0.0.0.0` or put a TLS reverse proxy in front for remote access). Auto-generated secrets are persisted in `/data/.0x40-secrets.env` (`chmod 600`) when not supplied via environment variables.

```bash
git clone https://github.com/Dreamer0iQ/0x40-cloud.git
cd 0x40-cloud
docker compose -f docker-compose.aio.yml up -d
```

Open `http://localhost:8080` to create the initial administrator account via `/setup`.

### Option 2: Production stack (Caddy + PostgreSQL + Redis)

Interactive installer (configures `.env`, generates secrets, sets up domain/HTTPS and local or S3 storage):

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Dreamer0iQ/0x40-cloud/refs/heads/main/install.sh)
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
sudo chown -R 1000:1000 ./backend/storage
chmod 700 ./backend/storage

docker compose up -d
```

`docker-compose.yml` uses `IMAGE_TAG=v2.6.3` by default. Pin any release tag in `.env`, or set `IMAGE_TAG=edge` for `main`.

### Local development

Exposes PostgreSQL, Redis, and the backend on `127.0.0.1` only:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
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

Full threat model, binary header layout, and vulnerability reporting instructions are documented in [SECURITY.md](SECURITY.md).

| Component | Implementation |
| --- | --- |
| Transport | TLS 1.3 (`X25519MLKEM768` via Caddy 2.9 / Go 1.26 stdlib), HSTS, first-party CSP with self-hosted fonts |
| At-rest encryption | `0X40V2` envelope format: random 256-bit DEK per file, AES-256-GCM 64 KiB chunks, full-header AAD, `HKDF-SHA256` subkeys, O(1) KEK epoch rotation |
| Client-side E2EE | `X25519 + ML-KEM-768` (Go stdlib `crypto/mlkem`) compiled to `0x40-crypto.wasm` for Drop-Box uploads, `.0x40enc` decryption, and `#key=` shares |
| Passwords & tokens | Argon2id (`m=65536, t=3, p=1`), transparent bcrypt upgrade on login, `HMAC-SHA256` hashed PATs and 2FA backup codes |
| Offline recovery | Encrypted catalog and KEKs sealed in `_0x40/manifest.enc`; recoverable via `0x40 rescue` without a running server or database |
| Audit log | Append-only `audit_logs` table with canonical JSON `HMAC-SHA256` hash chaining (`GET /api/admin/audit/verify`) |

---

## CLI (`0x40`) & WebDAV

Create a scoped Personal Access Token (`0x40_pat_*`) under **Settings → API & WebDAV**.

### WebDAV

Mount `https://<your-domain>/dav/` in macOS Finder, Windows Explorer, Linux file managers, Obsidian, or `rclone` using your username/email and a token with `dav:read` or `dav:write` scope. Account passwords are not accepted on `/dav/`.

### CLI

Prebuilt binaries for Linux, macOS, and Windows are attached to [GitHub Releases](https://github.com/Dreamer0iQ/0x40-cloud/releases).

```bash
# Save server URL and PAT (mode 0600)
0x40 login --url https://cloud.example.com --token 0x40_pat_...

# Upload stdin into encrypted storage and copy a 1h burn-after-read link
pg_dump mydb | 0x40 put - /backups/mydb.sql --share --ttl 1h --burn --copy

# Two-way sync with .0x40ignore, local stat-cache, and watch mode
0x40 bisync ./Documents /Documents --watch --interval 5s

# Generate an offline X25519 + ML-KEM-768 recovery keypair locally
0x40 keygen --out recovery-kit.txt

# Offline disaster recovery directly from S3 (no server or database required)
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
    Backend --> DB["PostgreSQL 16 or SQLite WAL"]
    Backend --> Cache["Redis 7 or In-Memory"]
    Backend -->|"0X40V2 Ciphertext"| Storage["Local Disk or S3"]
```

Repository layout:

- [backend/](backend) — Go 1.26 API server, WebDAV gateway, `0X40V2` crypto, `cmd/wasm-crypto`, `cmd/migrate`, and optional `-tags embedspa` single-binary mode.
- [frontend/vite-project/](frontend/vite-project) — React 19 + TypeScript + Vite SPA with self-hosted Inter and JetBrains Mono fonts.
- [cli/](cli) — `0x40` command-line client (`put`, `get`, `ls`, `share`, `sync`, `bisync`, `versions`, `decrypt`, `rescue`, `completion`).
- [management/](management) — Interactive `0x40-cloud` host management TUI.
- [Caddyfile](Caddyfile), [docker-compose.yml](docker-compose.yml), [docker-compose.aio.yml](docker-compose.aio.yml), [Dockerfile.aio](Dockerfile.aio) — deployment configs.

---

## Operations

- **Probes**: `GET /health` (liveness) and `GET /readyz` (checks database, storage backend, and Redis/cache).
- **Metrics**: `GET /metrics` exposes `ox40_*` Prometheus text metrics (restricted to loopback/RFC1918 by default, or authenticated via `METRICS_TOKEN`).
- **Host TUI**: `0x40-cloud` manages stack status, storage presets, domain/HTTPS, registration lock, quotas, and secret rotation on the host.

---

## Contributing & License

- **Security**: [SECURITY.md](SECURITY.md)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **License**: [MIT](LICENSE)
