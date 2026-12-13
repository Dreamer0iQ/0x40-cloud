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

## Highlights (v2.6)

* **15-Second Single-Container All-in-One (`Dockerfile.aio` / `docker-compose.aio.yml`)**: Run the entire cloud in **1 container** (`SQLite WAL` + in-memory cache + `//go:embed` SPA + auto-persisted secrets + First-Run Web Setup Wizard), or scale horizontally with PostgreSQL 16 + Redis 7 + Caddy 2.9.
* **True Browser WebAssembly Post-Quantum & Zero-Knowledge E2EE (`0x40-crypto.wasm`)**: Compiled directly from Go 1.26 stdlib (`X25519 + ML-KEM-768` NIST FIPS 203 + `0X40V2` AES-256-GCM) for **client-side PQ Drop-Boxes** (server never sees plaintext), **1-click in-browser `.0x40enc` decryption**, **Zero-Knowledge `#key=` share links**, and **local browser PQ keypair generation**.
* **Hyper-Fast Zero-Trust S3 Engine**: Connect **AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud Object Storage, Selectel**, or Local Disk with **adaptive Zstd compression** before encryption (`FlagCompressed`), **1-RTT Range 206** via 128B header LRU cache, **pre-upload SHA-256 instant dedup**, **S3 batch `DeleteObjects`**, and a bounded `singleflight` thumbnail pool.
* **Dropbox × Linear File Explorer & Spotlight Search**: Sortable List / 4-column Grid view, full keyboard navigation (`↑/↓`, `Enter`, `Space`, `F2`, `i`, `Del`, `⌘A`), right-click context menus, **File Inspector**, **Move / Copy modal**, **Inline CoW Markdown/code editor**, **Spotlight operator search** (`type:pdf`, `>10mb`, `is:e2ee`, `is:starred`, `in:<folder>`), **SHA-256 Duplicate Inspector**, and 100% air-gapped self-hosted typography (`Inter` + `JetBrains Mono`).
* **Pro Photos Timeline & Branded Public Galleries**: Pure-Go EXIF parser (`taken_at`, camera, GPS, portrait auto-rotate), Photos + Videos cursor-paginated infinite timeline, Lightbox EXIF drawer & multi-select curation, **Public Folder Photo Galleries** with sender notes, custom instance branding, dynamic OpenGraph tags, signed Drop-Box receipts, and **Webhook / ntfy / Telegram** alerts.
* **Modern Zero-Trust Auth & Tamper-Evident Auditing**: **Passkeys (FIDO2 / WebAuthn)**, **OIDC / SSO** (Pocket ID, Authentik, Authelia, Keycloak), fail-closed **ForwardAuth**, Argon2id password hashing, TOTP 2FA + backup codes, scoped **Personal Access Tokens**, **WebDAV (`/dav/`)**, **Hash-Chained Audit Log** with 1-click integrity verify, `/readyz`, and Prometheus `/metrics`.
* **Power-User CLI (`0x40 v2.6`)**: **`0x40 bisync --watch`** (3-way SHA-256 bidirectional sync + `.0x40ignore` + stat-cache), zero-`/tmp` streaming `stdin` (`pg_dump | 0x40 put -`), **`0x40 rescue --s3`** (zero-server offline S3 disaster recovery via pure-Go SigV4), `0x40 share --copy`, `completion bash|zsh|fish`, and global `--json`.

---

## Interface

<div align="center">
  <img src="docs/screenshots/demo.gif" alt="0x40 Cloud v2.6 Walkthrough — Explorer, File Inspector, Photo Timeline, Post-Quantum Key Rotation & Browser WASM PQ Drop-Box" width="900" style="border-radius: 10px;" />
  <p><em>Vercel × Dropbox minimalist UI — Explorer with List/Grid &amp; File Inspector, Spotlight Search, Pro Photo Timeline, O(1) KEK Rotation, Hash-Chained Audit Log &amp; Browser WASM PQ Drop-Boxes</em></p>
</div>

<details>
<summary><strong>View Full-Resolution Screenshots</strong></summary>
<br />

| Explorer + File Inspector (`X25519 + ML-KEM-768`) | Branded Public Photo Gallery &amp; Sender Notes |
| :---: | :---: |
| ![Explorer &amp; File Inspector](docs/screenshots/explorer-inspector.png) | ![Public Photo Gallery](docs/screenshots/public-gallery.png) |

| Admin — Tamper-Evident Hash-Chained Audit Log | Browser WASM Post-Quantum Drop-Box (`X25519 + ML-KEM-768`) |
| :---: | :---: |
| ![Hash-Chained Audit Log](docs/screenshots/audit-log.png) | ![Browser WASM PQ Drop-Box](docs/screenshots/dropbox-pq.png) |

| Dashboard (Encrypted S3 Gateway) | Admin — Crypto, O(1) KEK Rotation &amp; PQ Recovery |
| :---: | :---: |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Admin Crypto &amp; Maintenance](docs/screenshots/admin-crypto.png) |

</details>

---

## How 0x40 Cloud v2 Compares

| Feature | **0x40 Cloud v2.6** | Nextcloud | FileBrowser | Seafile |
| --- | --- | --- | --- | --- |
| **Core Focus** | Zero-trust personal cloud &amp; S3 gateway | Full groupware suite (calendar, mail, apps) | Lightweight local filesystem browser | Sync-centric team file server |
| **Deployment** | **1-Container AIO** (SQLite WAL) **OR** Full HA (PG + Redis + Caddy) | Multi-container PHP/Apache/DB | Single binary | Multi-service C/Python/MySQL |
| **Typical Idle RAM** | **~35–60 MB (AIO)** / ~100 MB (Full Stack) | 600 MB–2+ GB | ~20–40 MB | 300–600 MB |
| **Zero-Trust Encryption &amp; Browser PQ E2EE** | **Default on** (`0X40V2` + Zstd + Browser WASM `X25519 + ML-KEM-768` + ZK `#key=`) | Optional plugin (complex key recovery) | None built-in | Per-library opt-in |
| **Native Encrypted S3 Gateway** | **Built-in** (1-RTT Range 206, Dedup, Batch Delete, Offline `rescue --s3`) | External storage app (plaintext or SSE) | None | Pro edition only |
| **Auth &amp; Compliance** | **Passkeys, OIDC/SSO, ForwardAuth, 2FA, Argon2id, Hash-Chained Audit Log** | Via apps | Basic user auth | Supported |
| **Sync &amp; Drive Mounting** | **Embedded WebDAV + `0x40 bisync --watch` + Resumable CLI** | Desktop client + WebDAV | Web only | Proprietary client |

---

## Architecture

Run either the **Single-Container All-in-One** (`SQLite WAL` + in-memory cache + embedded SPA on `:8080`) or the full production stack behind **Caddy 2.9** (isolated `0x40-network`, zero exposed internal ports):

```mermaid
flowchart LR
    Client["Browser (WASM X25519+ML-KEM-768) / 0x40 CLI / WebDAV"] -->|"HTTPS :443 / HTTP/3 (TLS 1.3 X25519MLKEM768)"| Caddy["Caddy 2.9 Reverse Proxy"]
    Caddy -->|"/* (Static SPA + Self-Hosted Fonts + WASM)"| Frontend["Frontend SPA (React 19 / Unprivileged Nginx :8080)"]
    Caddy -->|"/api/*, /dav/*, /health, /readyz"| Backend["Go 1.26 API + WebDAV (:8080)"]
    Backend -->|"Metadata & Hash-Chained Audit"| DB["PostgreSQL 16 OR Pure-Go SQLite WAL"]
    Backend -->|"Rate Limits, Uploads & Sessions"| Cache["Redis 7 OR In-Memory Cache"]
    Backend -->|"0X40V2 AES-256-GCM (+ Adaptive Zstd) Ciphertext"| Storage["Encrypted Storage (Local Disk OR S3: AWS / R2 / MinIO / B2 / Yandex / Selectel)"]
```

* **[Backend](backend)**: Go 1.26 REST API + WebDAV (`/dav/`) with `0X40V2` streaming envelope encryption, adaptive Zstd, 128B Header LRU Cache, pure-Go EXIF, OIDC/Passkeys/ForwardAuth, Hash-Chained Audit Log, `/readyz`, `/metrics`, and optional `-tags embedspa` AIO mode.
* **[Browser WASM Crypto](backend/cmd/wasm-crypto)**: Shared `backend/internal/crypto` compiled to lazy-loaded `0x40-crypto.wasm` (`X25519 + ML-KEM-768` + ZK `#key=` encryption/decryption).
* **[Frontend](frontend/vite-project)**: React 19 + TypeScript 5 + Vite 7 SPA with self-hosted `Inter` &amp; `JetBrains Mono` fonts.
* **[Standalone CLI](cli)**: `0x40` (`bisync --watch`, `put`, `get`, `share --copy`, `versions`, `decrypt`, `rescue --s3`, `completion`, `--json`).
* **[Management TUI](management)**: Interactive Go terminal utility (`0x40-cloud`) built with Charmbracelet `huh`.

---

## Post-Quantum Cryptography (Honest Posture)

We do not use marketing buzzwords like "quantum-proof." Instead, 0x40 Cloud ships standardized protections built exclusively on **Go 1.26 stdlib** (`crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`) and **Caddy 2.9**:

| Layer | Mechanism | Status | Security Property |
| --- | --- | --- | --- |
| **In Transit** | `TLS 1.3 X25519MLKEM768` (Caddy 2.9 / Go 1.26 stdlib) | **Active** | Protects live traffic against Harvest-Now-Decrypt-Later (HNDL) capture using hybrid classical + ML-KEM-768 key exchange. |
| **At Rest (Symmetric)** | `AES-256-GCM` per-file DEKs + Adaptive Zstd + `HKDF-SHA256` + O(1) Key Rotation | **Active** | 256-bit symmetric keys retain an effective **128-bit post-quantum security margin** under Grover's algorithm; instant KEK rotation without re-uploading S3 blobs. |
| **Browser WASM PQ E2EE** | `0x40-crypto.wasm` (`X25519 + ML-KEM-768` + `0X40V2` TLV + ZK `#key=`) | **Active in v2.5+** | Client-side browser encryption for PQ Drop-Boxes, 1-click in-browser `.0x40enc` decryption, local browser PQ keygen, and Zero-Knowledge `#key=` links — server never sees plaintext or private keys. |
| **Offline Disaster Recovery** | `_0x40/manifest.enc` (`0X40PQEN`) + `0x40 rescue --s3` | **Active in v2.6** | One ~1.2 KiB hybrid PQ envelope seals the encrypted catalog &amp; KEKs under an offline public key — full S3/local recovery with **zero running server and zero database**. |

Read the complete cryptographic specification, **Argon2id** password hashing profile, and threat model in **[SECURITY.md](SECURITY.md)**.

---

## Quick Start

### 1. 15-Second Single-Container All-in-One (Zero External DB / Redis)

```bash
git clone https://github.com/Dreamer0iQ/0x40-cloud.git
cd 0x40-cloud
docker compose -f docker-compose.aio.yml up -d
# Open http://localhost:8080 to complete the First-Run Setup Wizard!
```

Runs everything (embedded SPA, Go API, WebDAV, pure-Go SQLite WAL, in-memory cache, and auto-persisted secrets in `/data/.0x40-secrets.env`) inside **1 container** on port `8080`. Add `S3_*` env vars anytime to back it with R2 / AWS S3 / MinIO / B2.

### 2. Full Production Stack (Caddy Auto-HTTPS + PostgreSQL 16 + Redis 7)

```bash
bash <(curl -Ls https://raw.githubusercontent.com/Dreamer0iQ/0x40-cloud/refs/heads/main/install.sh)
```

The installer automatically:
1. Checks/installs Docker and clones `0x40-cloud`.
2. Generates cryptographically strong secrets (`ENCRYPTION_KEY` 256-bit 64-char hex, `JWT_SECRET` 48-byte base64, random `DB_PASSWORD` &amp; `REDIS_PASSWORD`) and locks `.env` to `chmod 600`.
3. Walks you through **Domain (automatic HTTPS)** vs HTTP mode and **Storage Backend (`local` vs `s3`)**.
4. Hardens `./backend/storage` (`1000:1000`, `chmod 700`) and installs the global `0x40-cloud` command.

### 3. Manual Docker Compose Setup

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
