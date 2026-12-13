<div align="center">
  <img src="frontend/logo/logo_0x40.png" width="320" alt="0x40 Cloud Logo" />
  <h1>0x40 Cloud v2</h1>
  <p><strong>Self-hosted, encrypted personal cloud storage with local disk &amp; S3 backends, automatic HTTPS, 2FA, and interactive TUI management.</strong></p>
</div>

<div align="center">

[![Go](https://img.shields.io/badge/Go-1.24-00ADD8?style=for-the-badge&logo=go&logoColor=white)](https://go.dev/)
[![React](https://img.shields.io/badge/React-19-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Caddy](https://img.shields.io/badge/Caddy-2.9_Auto_HTTPS-1F88C0?style=for-the-badge&logo=caddy&logoColor=white)](https://caddyserver.com/)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)

</div>

---

## Highlights (v2)

* **Envelope Encryption (AES-256-GCM)**: Every file is encrypted with a unique random 256-bit Data Encryption Key (DEK) wrapped by your Master Key (`ENCRYPTION_KEY`) in authenticated 64 KiB chunks with Additional Authenticated Data (AAD). Supports constant-memory streaming and authenticated HTTP `Range` (`206 Partial Content`) video/audio seeking.
* **Local Disk & S3-Compatible Storage**: Store encrypted blobs on local disk or seamlessly connect **AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud Object Storage, Selectel**, or any custom S3-compatible provider. All files are encrypted *before* leaving your server.
* **Resumable Chunked Uploads**: Upload multi-gigabyte files reliably with chunked upload sessions, status resume, and up to 5 GB default single-file limit (configurable).
* **Automatic HTTPS out of the box**: Fronted by **Caddy 2.9** with automatic Let's Encrypt TLS certificates, HTTP/3, HSTS, security headers, and zero exposed database/Redis/backend host ports.
* **Two-Factor Authentication & Session Control**: RFC 6238 TOTP 2FA with QR setup & one-time backup codes, plus live active session management and instant session revocation via PostgreSQL + Redis.
* **Rich File Management & Sharing**: Folder hierarchy, recursive folder ZIP downloads, batch actions (move/delete/restore/download), image thumbnails, inline previews (images, video, audio, PDF, Markdown, DOCX, XLSX), trash & restore, starred items, and **file & folder public share links** with optional passwords, expiry, download limits, and preview controls.
* **Admin Panel & Interactive Management TUI**: First registered user becomes Admin (manage users, per-user quotas, global limits, registration toggle). Includes the `0x40-cloud` terminal UI for status, storage presets, domain/HTTPS setup, secret rotation, and lifecycle control.

---

## Interface

<div align="center">
  <img src="frontend/logo/dashboard.png" alt="0x40 Cloud Dashboard" style="border-radius: 8px; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);" />
  <p><em>Modern, responsive file management dashboard</em></p>
</div>

---

## Quick Start

### 1. One-Command Interactive Installer (Recommended)

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Dreamer0iQ/0x40-cloud/refs/heads/main/install.sh)
```

The installer will automatically:
1. Check/install Docker and clone `0x40-cloud`.
2. Generate cryptographically strong secrets (`ENCRYPTION_KEY` 256-bit 64-char hex, `JWT_SECRET` 48-byte base64, random `DB_PASSWORD` & `REDIS_PASSWORD`) and lock `.env` to `chmod 600`.
3. Walk you through configuring your **Domain (automatic HTTPS)** or HTTP mode, and **Storage Backend (`local` vs `s3`)**.
4. Harden `./backend/storage` (`1000:1000`, `chmod 700`) and install the global `0x40-cloud` management command.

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

# Start the production stack
docker compose up -d
```

For local development (exposing PostgreSQL, Redis, and Backend on `127.0.0.1` only):

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
```

---

## S3-Compatible Storage Support

0x40 Cloud v2 supports any S3-compatible object store by setting `STORAGE_BACKEND=s3` in `.env` (or selecting a preset in the `0x40-cloud` Management TUI):

| Provider | `S3_ENDPOINT` | `S3_REGION` | `S3_USE_PATH_STYLE` |
| --- | --- | --- | --- |
| **AWS S3** | *(leave empty)* | `us-east-1` *(your region)* | `false` |
| **Cloudflare R2** | `https://<ACCOUNT_ID>.r2.cloudflarestorage.com` | `auto` | `false` |
| **MinIO (Self-Hosted)** | `http://minio:9000` *(or your URL)* | `us-east-1` | `true` |
| **Backblaze B2** | `https://s3.<REGION>.backblazeb2.com` | `<REGION>` *(e.g. `us-west-004`)* | `false` |
| **Yandex Cloud** | `https://storage.yandexcloud.net` | `ru-central1` | `false` |
| **Selectel** | `https://s3.ru-1.storage.selcloud.ru` | `ru-1` | `false` |
| **Custom S3** | Your S3 endpoint URL | Provider region | `true` or `false` |

> **Zero-trust storage layer**: Objects are encrypted with per-file AES-256-GCM before upload and stored under opaque keys (`users/<uid>/<uuid>.enc`). Your S3 provider never receives plaintext files or original filenames.

---

## Architecture

All internal services run on an isolated Docker bridge network (`0x40-network`); only **Caddy** is exposed to the host on ports `80` and `443`.

```text
Internet / LAN
      │
      ▼  :80 / :443 (TLS 1.3 + HTTP/3)
┌────────────────────────────────────────────────────────┐
│  0x40-caddy  (Caddy 2.9 — Auto HTTPS & Security Headers)│
└──────────────┬─────────────────────────┬───────────────┘
               │ /api/*, /health         │ /*
               ▼                         ▼
    ┌────────────────────┐    ┌────────────────────────┐
    │  0x40-backend      │    │  0x40-frontend         │
    │  Go 1.24 API (:8080)│    │  React 19 SPA (:8080)  │
    └──┬───────┬──────┬──┘    │  (unprivileged nginx)  │
       │       │      │       └────────────────────────┘
       ▼       ▼      ▼
  PostgreSQL Redis  Storage
  16 (SCRAM) 7 (PW) Local Disk OR S3 (AES-256-GCM)
```

* **[Backend](backend)**: Go 1.24 REST API with chunked AES-256-GCM envelope encryption, resumable uploads, HTTP Range streaming, TOTP 2FA, session revocation, public shares, and admin APIs.
* **[Frontend](frontend/vite-project)**: React 19 + TypeScript + Vite SPA served by non-root unprivileged Nginx on internal port `8080`.
* **[Management TUI](management)**: Interactive Go terminal interface (`0x40-cloud`) built with Charmbracelet `huh`.
* **[Caddyfile](Caddyfile)**: Caddy 2.9 gateway with automatic Let's Encrypt HTTPS, strict security headers, and unbuffered streaming (`flush_interval -1`).
* **PostgreSQL 16 & Redis 7**: Internal-only metadata store (SCRAM-SHA-256) and authenticated session/rate-limit cache.

---

## Management TUI (`0x40-cloud`)

Run `0x40-cloud` anywhere on the host after installation to open the interactive terminal dashboard:

* **Status & Info** — Live health of all 5 containers (`caddy`, `backend`, `frontend`, `postgres`, `redis`), domain/URL, active storage backend & bucket, quotas, registration state, and secret validation checks.
* **Configure Storage (Local / S3)** — Switch between Local Disk and pre-configured S3 presets (**AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud, Selectel, Custom**) with automatic restart.
* **Configure Domain & HTTPS** — Switch between automatic Let's Encrypt HTTPS for your domain and IP/HTTP mode, automatically updating `ALLOWED_ORIGINS` and restarting Caddy + Backend.
* **Toggle Registration** — Open or close public account creation in one click.
* **Generate / Rotate Secrets** — Safely rotate `JWT_SECRET` only (invalidates active sessions without touching files) or rotate all secrets with explicit warnings.
* **Edit Quotas** — Adjust default per-user storage limits and max single-file upload size.
* **Start / Stop Cloud** — Pull images and start or stop the entire Docker Compose stack.

---

## Security

0x40 Cloud v2 implements envelope encryption (per-file DEK + 64 KiB chunked AES-256-GCM + AAD), stateful session revocation, TOTP 2FA, rate limiting, automatic HTTPS, unprivileged containers, and zero exposed backend/DB host ports.

Read the complete security architecture, operational hardening checklist, and vulnerability disclosure policy in **[SECURITY.md](SECURITY.md)**.
