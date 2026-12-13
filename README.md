<div align="center">
  <img src="frontend/logo/logo_0x40.png" width="320" alt="0x40 Cloud Logo" />
  <h1>0x40 Cloud v2</h1>
  <p><strong>Zero-Trust Personal Cloud &amp; S3 File Gateway — Dropbox + WeTransfer + rclone crypt with Linear-grade minimalism.</strong></p>

  <p>
    <a href="https://github.com/Dreamer0iQ/0x40-cloud/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Dreamer0iQ/0x40-cloud/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
    <a href="https://github.com/Dreamer0iQ/0x40-cloud/releases/latest"><img src="https://img.shields.io/github/v/release/Dreamer0iQ/0x40-cloud?style=flat-square&logo=github&label=Release" alt="Latest Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22C55E?style=flat-square" alt="License: MIT" /></a>
    <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.26" /></a>
    <a href="https://react.dev/"><img src="https://img.shields.io/badge/React-19-20232A?style=flat-square&logo=react&logoColor=61DAFB" alt="React 19" /></a>
    <a href="https://github.com/Dreamer0iQ/0x40-cloud/pkgs/container/0x40-cloud%2Fbackend"><img src="https://img.shields.io/badge/Arch-amd64%20%7C%20arm64-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Multi-Arch amd64 | arm64" /></a>
    <a href="SECURITY.md#2-post-quantum-cryptography-posture"><img src="https://img.shields.io/badge/Post--Quantum-Ready-7C3AED?style=flat-square" alt="Post-Quantum Ready" /></a>
  </p>
</div>

---

## Highlights (v2)

* **Frozen `0X40V2` Envelope Encryption (`AES-256-GCM` + `HKDF-SHA256`)**: Every object gets a random 256-bit Data Encryption Key (DEK) wrapped by an HKDF-derived KEK inside an authenticated 128-byte header with full-header AAD, `kek_id` key-rotation metadata, and a TLV extension hook (`ext_header_len`) for future hybrid PQC wrapping. Streams in 64 KiB authenticated chunks with constant memory and `HTTP 206` Range seeking.
* **Local Disk & Zero-Trust S3 Gateway**: Store encrypted blobs locally or connect **AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud Object Storage, Selectel**, or any S3-compatible bucket. Files are encrypted *before* leaving your server under opaque `users/<uid>/<uuid>.enc` keys.
* **Resumable Chunked Uploads**: Reliably upload multi-gigabyte files with resumable chunk sessions and configurable upload limits (5 GiB default).
* **Automatic HTTPS & Zero Exposed Internal Ports**: Fronted by **Caddy 2.9** with automatic Let's Encrypt / ZeroSSL TLS, HTTP/3, TLS 1.3 (`X25519MLKEM768`), HSTS, CSP, and zero exposed Postgres/Redis/Backend host ports.
* **Hardened Auth, TOTP 2FA & Session Control**: RFC 6238 TOTP 2FA with replay protection and `HMAC-SHA256` one-time backup codes, login timing-oracle defense, atomic first-admin lock, `Sec-Fetch-Site` CSRF guard, and live PostgreSQL + Redis session revocation.
* **Fast File Experience & Protected Sharing**: Folder hierarchy, recursive folder ZIP streaming, server-side encrypted image thumbnails, inline previews (images, HEIC, video, audio, PDF, Markdown, DOCX, XLSX), batch actions, trash/starred views, and **file & folder share links** with optional passwords, expiry, download limits, and preview toggles.
* **Admin Panel & Interactive Management TUI**: Manage users, quotas, and registration lock from the web Admin UI or the interactive `0x40-cloud` terminal dashboard (`linux/amd64` & `linux/arm64`).

---

## Interface

<div align="center">
  <img src="docs/screenshots/demo.gif" alt="0x40 Cloud v2.3 Walkthrough — Dashboard, CoW Version History, Photo Timeline, Post-Quantum Key Rotation & Offline PQ Drop-Box" width="900" style="border-radius: 10px;" />
  <p><em>Dark-first minimalist UI — encrypted S3 Dashboard, CoW Version History, Photo Timeline, O(1) KEK Rotation &amp; PQ Disaster Recovery, and Offline-Key PQ Drop-Boxes</em></p>
</div>

<details>
<summary><strong>View Full-Resolution Screenshots (v2.3.0)</strong></summary>
<br />

| Dashboard (Encrypted S3 Gateway) | Admin — Crypto, O(1) KEK Rotation &amp; PQ Recovery |
| :---: | :---: |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Admin Crypto & Maintenance](docs/screenshots/admin-crypto.png) |

| Copy-on-Write File Version History | Offline-Key PQ Drop-Box (`X25519 + ML-KEM-768`) |
| :---: | :---: |
| ![CoW File Version History](docs/screenshots/storage-versions.png) | ![Offline PQ Drop-Box](docs/screenshots/dropbox-pq.png) |

</details>

---

## How 0x40 Cloud v2 Compares

| Feature | **0x40 Cloud v2** | Nextcloud | FileBrowser | Seafile |
| --- | --- | --- | --- | --- |
| **Core Focus** | Zero-trust personal cloud & S3 gateway | Full groupware suite (calendar, mail, apps) | Lightweight local filesystem browser | Sync-centric team file server |
| **Typical Idle RAM** | **~80–150 MB** (Go + Caddy + PG/Redis) | 600 MB–2+ GB (PHP/Apache/DB) | ~20–40 MB (single binary) | 300–600 MB (C/Python/MySQL) |
| **Zero-Trust Encryption at Rest** | **Default on** (`0X40V2` per-file AES-256-GCM + AAD) | Optional plugin (complex key recovery) | None built-in | Per-library opt-in |
| **Native Encrypted S3 Gateway** | **Built-in** (AWS, R2, MinIO, B2, Yandex, Selectel) | External storage app (plaintext or SSE) | None | Pro edition only |
| **Auto-HTTPS Out of the Box** | **Built-in** (Caddy 2.9, HTTP/3, TLS 1.3 PQ) | Manual reverse proxy | Manual reverse proxy | Manual reverse proxy |
| **Range Streaming & Chunked Uploads** | **Built-in** (constant-memory encrypted `HTTP 206`) | Supported | Direct disk only | Block-based sync |
| **TOTP 2FA, Sessions & Protected Shares** | **Built-in** (TOTP replay guard, password/limit shares) | Via apps | Basic user auth | Supported |
| **Multi-Arch (`amd64` / `arm64`)** | **Native** (Docker + standalone TUI binaries) | Yes | Yes | Partial (arm64 community) |

---

## Architecture

All internal services communicate exclusively over the isolated `0x40-network` Docker bridge; only **Caddy 2.9** binds host ports `80` and `443`.

```mermaid
flowchart LR
    Client["Browser / Client"] -->|"HTTPS :443 / HTTP/3 (TLS 1.3 X25519MLKEM768)"| Caddy["Caddy 2.9 Reverse Proxy"]
    Caddy -->|"/* (Static SPA)"| Frontend["Frontend SPA (React 19 / Unprivileged Nginx :8080)"]
    Caddy -->|"/api/*, /health (Streaming)"| Backend["Go 1.26 API (:8080)"]
    Backend -->|"Metadata (SCRAM-SHA-256)"| Postgres["PostgreSQL 16"]
    Backend -->|"Sessions, Replay & Rate Limits"| Redis["Redis 7"]
    Backend -->|"0X40V2 AES-256-GCM Ciphertext"| Storage["Encrypted Storage (Local Disk OR S3: AWS / R2 / MinIO / B2 / Yandex / Selectel)"]
```

* **[Backend](backend)**: Go 1.26 REST API with frozen `0X40V2` streaming envelope encryption, `HKDF-SHA256` key derivation, resumable uploads, authenticated HTTP Range streaming, TOTP 2FA, session revocation, protected shares, and admin APIs.
* **[Frontend](frontend/vite-project)**: React 19 + TypeScript 5 + Vite 7 SPA served by non-root unprivileged Nginx on internal port `8080`.
* **[Management TUI](management)**: Interactive Go terminal utility (`0x40-cloud`) built with Charmbracelet `huh`.
* **[Caddyfile](Caddyfile)**: Caddy 2.9 gateway with automatic Let's Encrypt HTTPS, CSP & security headers, and unbuffered streaming (`flush_interval -1`).
* **PostgreSQL 16 & Redis 7**: Internal-only metadata database (`scram-sha-256`) and password-authenticated session/rate-limit/replay cache.

---

## Post-Quantum Cryptography (Honest Posture)

We do not use marketing buzzwords like "quantum-proof." Instead, 0x40 Cloud ships standardized protections built exclusively on **Go 1.26 stdlib** (`crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`) and **Caddy 2.9**:

| Layer | Mechanism | Status | Security Property |
| --- | --- | --- | --- |
| **In Transit** | `TLS 1.3 X25519MLKEM768` (Caddy 2.9 / Go 1.26 stdlib) | **Active** | Protects live traffic against Harvest-Now-Decrypt-Later (HNDL) capture using hybrid classical + ML-KEM-768 key exchange. |
| **At Rest (Symmetric)** | `AES-256-GCM` per-file DEKs + `HKDF-SHA256` + O(1) Key Rotation | **Active** | 256-bit symmetric keys retain an effective **128-bit post-quantum security margin** under Grover's algorithm; instant KEK rotation without re-uploading S3 blobs. |
| **Disaster Recovery (`_0x40/manifest.enc`)** | Hybrid `X25519 + ML-KEM-768` (`0X40PQEN`) + `0x40 rescue` | **Active in v2.3** | One ~1.2 KiB hybrid PQ envelope seals the encrypted catalog & KEKs under an offline public key — full S3/local recovery with **zero PostgreSQL**. |
| **Offline-Key PQ Drop-Boxes** | `0X40V2` `FlagE2EE \| FlagExtHeader` + TLV `X25519 + ML-KEM-768` | **Active in v2.3** | Anonymous uploads are encrypted directly to an offline hybrid public key; even a full VPS compromise cannot decrypt received files. |

Read the complete cryptographic specification, **Argon2id** password hashing profile, and threat model in **[SECURITY.md](SECURITY.md)**.

---

## Quick Start

### 1. One-Command Interactive Installer (Recommended)

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Dreamer0iQ/0x40-cloud/refs/heads/main/install.sh)
```

The installer automatically:
1. Checks/installs Docker and clones `0x40-cloud`.
2. Generates cryptographically strong secrets (`ENCRYPTION_KEY` 256-bit 64-char hex, `JWT_SECRET` 48-byte base64, random `DB_PASSWORD` & `REDIS_PASSWORD`) and locks `.env` to `chmod 600`.
3. Walks you through **Domain (automatic HTTPS)** vs HTTP mode and **Storage Backend (`local` vs `s3`)**.
4. Hardens `./backend/storage` (`1000:1000`, `chmod 700`) and installs the global `0x40-cloud` command.

### 2. Manual Docker Compose Setup

```bash
git clone https://github.com/Dreamer0iQ/0x40-cloud.git
cd 0x40-cloud

# Create .env from template and restrict permissions
cp .env.example .env
chmod 600 .env

# Generate required secrets and edit .env (DOMAIN, ALLOWED_ORIGINS, optional S3_*)
#   ENCRYPTION_KEY: openssl rand -hex 32
#   JWT_SECRET:     openssl rand -base64 48
#   DB_PASSWORD:    openssl rand -hex 16
#   REDIS_PASSWORD: openssl rand -hex 16
nano .env

# Prepare hardened local storage directory
mkdir -p ./backend/storage
sudo chown -R 1000:1000 ./backend/storage
chmod 700 ./backend/storage

# Start the production stack (optionally set IMAGE_TAG=v2.0.0 in .env to pin a release)
docker compose up -d
```

> **Release channels**: `docker-compose.yml` defaults to `IMAGE_TAG=latest` (updated only on stable SemVer releases). Set `IMAGE_TAG=v2.0.0` to pin a specific version, or `IMAGE_TAG=edge` to track `main`.

For local development (exposing PostgreSQL, Redis, and Backend on `127.0.0.1` only):

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
```

---

## S3-Compatible Storage Support

Set `STORAGE_BACKEND=s3` in `.env` (or choose a preset in `0x40-cloud`):

| Provider | `S3_ENDPOINT` | `S3_REGION` | `S3_USE_PATH_STYLE` |
| --- | --- | --- | --- |
| **AWS S3** | *(leave empty)* | `us-east-1` *(your region)* | `false` |
| **Cloudflare R2** | `https://<ACCOUNT_ID>.r2.cloudflarestorage.com` | `auto` | `false` |
| **MinIO (Self-Hosted)** | `http://minio:9000` *(or your URL)* | `us-east-1` | `true` |
| **Backblaze B2** | `https://s3.<REGION>.backblazeb2.com` | `<REGION>` *(e.g. `us-west-004`)* | `false` |
| **Yandex Cloud** | `https://storage.yandexcloud.net` | `ru-central1` | `false` |
| **Selectel** | `https://s3.ru-1.storage.selcloud.ru` | `ru-1` | `false` |
| **Custom S3** | Your S3 endpoint URL | Provider region | `true` or `false` |

> **Zero-trust storage layer**: Objects are encrypted with per-file `0X40V2` AES-256-GCM before upload and stored under opaque keys (`users/<uid>/<uuid>.enc`). Your S3 provider never sees plaintext files or original filenames.

---

## Management TUI (`0x40-cloud`)

Run `0x40-cloud` anywhere on the host (or download standalone `linux/amd64` & `linux/arm64` binaries from [GitHub Releases](https://github.com/Dreamer0iQ/0x40-cloud/releases)):

* **Status & Info** — Live health of all 5 containers (`caddy`, `backend`, `frontend`, `postgres`, `redis`), domain/URL, active storage backend & bucket, quotas, registration state, and secret validation.
* **Configure Storage (Local / S3)** — Switch between Local Disk and pre-configured S3 presets with automatic restart.
* **Configure Domain & HTTPS** — Switch between automatic Let's Encrypt HTTPS and HTTP mode, updating `ALLOWED_ORIGINS` automatically.
* **Toggle Registration** — Open or close public account creation in one step.
* **Generate / Rotate Secrets** — Rotate `JWT_SECRET` safely without touching encrypted files, or rotate all secrets with explicit warnings.
* **Edit Quotas & Lifecycle** — Adjust storage/upload quotas, pull images, and start or stop the stack.

---

## Native Drive (WebDAV) & `0x40` CLI

Create a Scoped Personal Access Token (`0x40_pat_*`) in **Settings → API & WebDAV**:

* **Mount as a Native Drive (WebDAV)**: Connect macOS Finder (`Cmd+K`), Windows Explorer, Linux GNOME/Dolphin, Obsidian, or `rclone` to `https://cloud.example.com/dav/` using your email/username and a `dav:write` (or `dav:read`) token as password. Main account passwords are never accepted for WebDAV.
* **Standalone Static CLI (`0x40`)**: Download prebuilt zero-dependency binaries (`linux`/`darwin`/`windows`) from [GitHub Releases](https://github.com/Dreamer0iQ/0x40-cloud/releases):

```bash
# Authenticate once (saved with chmod 0600)
0x40 login --url https://cloud.example.com --token 0x40_pat_...

# Pipe backups straight into encrypted S3 with a 1-hour self-destructing link
pg_dump mydb | 0x40 put - /backups/mydb.sql --share --ttl 1h --burn

# Fast SHA-256 delta sync of a local folder
0x40 sync ./Documents /Documents --dry-run

# Generate an offline X25519 + ML-KEM-768 recovery keypair locally
0x40 keygen --out recovery-kit.txt

# Offline disaster recovery from raw S3/local ciphertext (zero PostgreSQL required)
0x40 rescue --source ./storage-backup --key recovery-kit.txt --out ./restored --versions

# Migrate raw 0X40V2 ciphertext between Local Disk and S3 (no ENCRYPTION_KEY needed)
docker compose exec backend ./0x40-migrate --direction local-to-s3 --dry-run
```

---

## Roadmap

| Release | Theme | Key Capabilities |
| --- | --- | --- |
| **`v2.0.0`** | Zero-Trust Core & S3 Gateway | Local + S3 storage, frozen `0X40V2` envelope encryption + `HKDF-SHA256`, chunked uploads, HTTP Range streaming, thumbnails, TOTP 2FA + replay guard, protected shares, Caddy 2.9 auto-HTTPS, multi-arch release |
| **`v2.1.0`** | Zero-Friction Sharing & Media UX | **Drop-Boxes** (encrypted write-only upload links with password/quotas/QR), **Burn-after-read** self-destructing links, **`Ctrl+V` Instant Upload + 1-Click 24h Share**, **Photo Timeline & Lightbox** (`←/→`, zoom, `S`/`L`/`I`) |
| **`v2.2.0`** | Native OS & Power-User Access | **Scoped Personal Access Tokens (`0x40_pat_*`)**, built-in **WebDAV (`/dav/`)** over Caddy HTTPS (Finder/Explorer/Obsidian/`rclone`), zero-dependency static Go CLI **`0x40`** (`put --share --burn`, `sync`) |
| **`v2.3.0`** *(Current)* | Resilience, PQC Recovery & Zero Lock-in | **Argon2id** password hardening (transparent bcrypt upgrade), CoW **file versioning** + **Janitor** (trash auto-purge & orphan GC), instant **O(1) key rotation**, hybrid **`X25519 + ML-KEM-768`** encrypted manifest (`_0x40/manifest.enc`) + offline **`0x40 rescue`**, **offline-key PQ Drop-Boxes**, and raw-ciphertext **`0x40-migrate`** (`local ↔ s3`) |

---

## Security, Contributing & License

* **Security & Vulnerability Disclosure**: See **[SECURITY.md](SECURITY.md)** (do not report security bugs in public issues).
* **Contributing**: Read **[CONTRIBUTING.md](CONTRIBUTING.md)** and our **[Code of Conduct](CODE_OF_CONDUCT.md)**.
* **Changelog**: Track release history in **[CHANGELOG.md](CHANGELOG.md)**.
* **License**: Released under the **[MIT License](LICENSE)** — Copyright © 2025–2026 Dreamer0iQ.
