# Changelog

All notable changes to **0x40 Cloud** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [2.6.0] - 2026-12-13

**Hyper-Fast S3 Engine** (adaptive Zstd compression in `0X40V2`, 1-RTT Range 206 header LRU cache, pre-upload SHA-256 instant dedup, S3 batch `DeleteObjects`, bounded `singleflight` thumbnail pool), **Pro Photos** (pure-Go EXIF parser + portrait auto-rotate + videos + infinite cursor timeline + multi-select curation), **Branded Public Photo Galleries & Alerts** (Telegram / ntfy / HMAC Webhook + dynamic OpenGraph + signed Drop-Box receipts), and **Power-User CLI `v2.6`** (`0x40 bisync --watch`, `.0x40ignore`, stat-cache, zero-`/tmp` streaming `stdin`, `0x40 rescue --s3`, `0x40 share --copy`, shell completions & `--json`).

### Added
- **Hyper-Fast S3 Engine & Adaptive Zstd (`backend/internal/crypto`, `storage`, `services`)**:
  - **Adaptive Zstd Compression (`FlagCompressed = 1 << 2` in `0X40V2`)**: automatically compresses compressible uploads (text, Markdown, JSON, SQL, CSV, logs, code, tar, SVG) via `klauspost/compress/zstd` before AES-256-GCM encryption only when shrinking >=10%, skipping already-compressed media & archives for O(1) seek performance; 100% backward-compatible with backend, WASM, and `0x40` CLI.
  - **128B `0X40V2` Header LRU Cache (`HeaderCache`, 2048 entries)**: eliminates redundant S3 header GETs so HTTP `Range 206` streaming & video seeks complete in 1 S3 round-trip.
  - **Pre-Upload SHA-256 Instant Deduplication (`POST /api/files/uploads/init`)**: detects exact user-owned SHA-256 + size matches before chunk transfer and performs instant CoW encrypted object copy (`200 OK`, `deduplicated: true`).
  - **S3 Batch `DeleteObjects` (`storage.DeleteBatch`)**: chunks up to 1,000 keys per S3 `DeleteObjects` API call across Empty Trash, Delete Folder, and Janitor GC; tuned S3 multipart uploader (`8 MiB` parts, concurrency `4`).
  - **Bounded `singleflight` Thumbnail Pool**: caps concurrent image decoding (`max(2, min(8, NumCPU))`) and coalesces duplicate thumbnail requests via `singleflight.Group`.
- **Pro Photos Timeline & Pure-Go EXIF (`backend/internal/exif`, `frontend/pages/images`)**:
  - **Zero-Dependency Pure-Go JPEG EXIF Parser**: parses Little-Endian & Big-Endian TIFF/EXIF/GPS tags (`DateTimeOriginal`, camera Make/Model, dimensions, Orientation 1–8, decimal GPS coordinates) with strict bounds & loop safety.
  - **EXIF Orientation Auto-Rotate**: upright portrait JPEG thumbnails for iPhone/Android shots.
  - **Cursor-Paginated Media Timeline (`GET /api/files/media`)**: combines Photos & Videos sorted by `COALESCE(taken_at, created_at) DESC, id DESC` with infinite scroll (`IntersectionObserver`) and no 200-item ceiling.
  - **Pro Lightbox & Curation**: inline HTML5 `<video>` playback, full EXIF & GPS metadata drawer (`i`), soft-delete (`Del`) with Undo toast & auto-advance, segmented `All / Photos / Videos` filter pills, and multi-select batch curation (Star, ZIP Download, Delete).
- **Branded Public Photo Gallery Shares, OpenGraph & Alerts**:
  - **Public Folder Photo Gallery (`GET /api/public/share/:token/thumbnail/:file_id`)**: responsive thumbnail gallery grid with Gallery/List toggle and inline Public Lightbox (`←`/`→`, `Esc`, Download) on shared folders, plus optional **Sender Notes** (`sender_note`, up to 500 chars) and custom **Instance Branding** (`GET /api/public/branding`).
  - **Dynamic OpenGraph Meta Injection (`internal/spa/og.go`)**: injects safe HTML-escaped `og:title`, `og:description`, and Twitter Card tags for public `/share/:token` and `/drop/:token` links without ever leaking locked share filenames or notes.
  - **Cryptographic Drop-Box Delivery Receipts**: HMAC-SHA256 signed receipt (`receipt_id`, UTC timestamp, SHA-256, PQ KEM fingerprint, signature) with 1-click `.txt` download on `DropBoxPage`.
  - **SSRF-Hardened Async Alerts (`NotificationService`)**: dispatches Drop-Box upload & Share download/burn alerts to **Webhook** (with `X-0x40-Signature` HMAC-SHA256), **ntfy**, and **Telegram Bot API**, configurable in Admin with **Send Test Alert** (`POST /api/admin/notifications/test`).
- **Power-User CLI `v2.6.0` (`cli/`)**:
  - **`0x40 bisync <local> <remote> [--watch] [--interval 5s] [--conflict keep-both|local|remote]`**: 3-way SHA-256 bidirectional sync with persistent `.0x40-bisync-state.json`, `.0x40ignore` gitignore-style exclusions, local `.0x40-statcache.json` (`mtime+size -> sha256`), and zero-data-loss conflict copies.
  - **Zero-`/tmp` Streaming `stdin` (`0x40 put -`)**, pre-upload SHA-256 dedup, persistent resumable chunk sessions (`~/.config/0x40/uploads.json`), and HTTP `429 Retry-After` backoff.
  - **Offline S3 Disaster Recovery (`0x40 rescue --s3`)**: pure-Go AWS SigV4 `ListObjectsV2` + `GetObject` client rescuing encrypted archives straight from AWS S3, Cloudflare R2, MinIO, Backblaze B2, or Yandex Object Storage with zero running server.
  - **Ergonomics**: `0x40 share --copy` / `0x40 put --share --copy` clipboard support, `0x40 completion bash|zsh|fish`, global `--json` output across all commands, and `FlagCompressed` Zstd decryption.

---

## [2.5.0] - 2026-12-13

15-second **Single-Container All-in-One** deployment (`SQLite WAL` + in-memory cache + `//go:embed` SPA + First-Run Setup Wizard), **True Browser WASM Post-Quantum E2EE** (`X25519 + ML-KEM-768` + 1-click `.0x40enc` browser decrypt + Zero-Knowledge `#key=` share links), **OIDC/SSO + ForwardAuth + Passkeys (WebAuthn)**, **Tamper-Evident Hash-Chained Audit Log**, `/readyz`, and Prometheus `/metrics`.

### Added
- **Single-Container All-in-One (`Dockerfile.aio`, `docker-compose.aio.yml`, `-tags embedspa`)**:
  - Pure-Go **SQLite WAL** database driver (`DB_DRIVER=sqlite`, `CGO_ENABLED=0`, `PRAGMA journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`) alongside PostgreSQL, with dialect-portable Spotlight search, Storage stats, Duplicates, Folder moves, and Share/Drop-Box atomic counters.
  - **Zero-Redis In-Memory Cache Mode**: leaving `REDIS_HOST=""` (or `CACHE_DRIVER=memory`) seamlessly activates thread-safe in-memory rate limiting, chunked upload session tracking, 2FA challenges/lockouts, WebDAV auth lockouts, and recent activity.
  - **`//go:embed` SPA & Auto-Bootstrapping Secrets (`entrypoint-aio.sh`)**: single binary serves the entire web UI + API + WebDAV on `:8080`, persisting auto-generated `JWT_SECRET` & `ENCRYPTION_KEY` in `/data/.0x40-secrets.env` (`chmod 600`) when unset.
  - **First-Run Web Setup Wizard (`/setup`, `/api/setup/status`, `POST /api/setup/init`)**: atomic first-admin creation & instance configuration that permanently locks with `409 Conflict` once initialized.
- **True Browser WebAssembly Post-Quantum & Zero-Knowledge E2EE (`0x40-crypto.wasm`)**:
  - Compiled `backend/internal/crypto` (`0X40V2` AES-256-GCM + `X25519 + ML-KEM-768` NIST FIPS 203) to lazy-loaded WebAssembly (`0x40-crypto.wasm` + `wasm_exec.js`, strict `'wasm-unsafe-eval'` CSP).
  - **Client-Side PQ Drop-Boxes (`POST /api/public/drop/:token/init` + `X-0x40-PreEncrypted: 1`)**: browsers encrypt uploads locally with the recipient's `0x40_pqpub_...` key before uploading; server validates the `0X40V2` header, TLV hybrid KEM, recipient fingerprint, and exact ciphertext length without ever seeing plaintext.
  - **1-Click In-Browser `.0x40enc` Decryptor (`PQDecryptModal`)**: decrypt PQ E2EE files right inside the File Inspector or Explorer using an offline `0x40_pqsec_...` key or `recovery-kit.txt` (held strictly in tab memory), with SHA-256 verification, inline image/PDF/text preview, and local save.
  - **Zero-Knowledge `#key=` Share Links (`POST /api/shares/zk`)**: encrypt files in-browser with a random 256-bit key stored strictly in the URL `#key=` fragment (never transmitted to the server), auto-decrypted client-side in `DownloadPage` with preview, download, password lock, and Burn-After-Read support.
  - **Local Browser PQ Keygen**: Admin → Crypto & Maintenance now generates `X25519 + ML-KEM-768` recovery keypairs 100% locally in WebAssembly so private keys never touch the server.
- **OIDC / SSO, Fail-Closed ForwardAuth & Passkeys (WebAuthn)**:
  - **Pure-Go OIDC Discovery + PKCE (`S256`) + JWKS (`RS256` / `ES256`)**: works out of the box with Pocket ID, Authentik, Authelia, Keycloak, and Zitadel (`/api/auth/providers`, `/api/auth/oidc/login`, `/api/auth/oidc/callback`).
  - **Fail-Closed Reverse-Proxy ForwardAuth (`/api/auth/forward-login`)**: validates direct TCP `RemoteAddr` against `TRUSTED_PROXY_CIDRS` (never trusting spoofable `X-Forwarded-For`) before accepting `TRUSTED_PROXY_AUTH_HEADER`.
  - **FIDO2 / WebAuthn Passkeys (`github.com/go-webauthn/webauthn`)**: register & manage hardware keys / Touch ID / Windows Hello in Settings → Security & 2FA, and sign in passwordlessly (email-scoped or discoverable/usernameless) from `/login`.
- **Tamper-Evident Hash-Chained Audit Log & Production Observability**:
  - Append-only `audit_logs` table chaining every security event via `SHA-256(prev_hash || ts || actor || action || target || metadata)` with `GET /api/admin/audit`, `GET /api/admin/audit/verify`, `GET /api/auth/audit`, and a new **Audit Log** tab in Admin with 1-click cryptographic chain verification.
  - Deep readiness probe `GET /readyz` (pings DB, Storage backend, and Redis/memory cache) and zero-dependency Prometheus exposition endpoint `GET /metrics` (guarded by `METRICS_TOKEN` or loopback/RFC1918).

---

## [2.4.0] - 2026-12-13

Critical reliability & security fixes, full **Dropbox × Linear** File Explorer UX, Spotlight operator search, SHA-256 Duplicate Inspector, inline CoW Markdown/code editor, and 100% air-gapped self-hosted typography (`Inter` + `JetBrains Mono`).

### Added
- **Full Dropbox × Linear File Explorer (`frontend/`)**:
  - Clickable sortable columns (`Name`, `Modified`, `Size`, folders always grouped first) and persisted **List / Grid View** toggle with 4-column Vercel × Dropbox cards.
  - Header **Select All** (with indeterminate state), folder checkboxes, `Shift+Click` range selection, and centered floating batch bar (`Move`, `Copy`, `Download ZIP`, `Delete`).
  - Right-click context menu & keyboard-accessible `⋯` menu (`Preview`, `Download`, `Inspect`, `Move to…`, `Copy to…`, `Version history`, `Share`, `Create Drop-Box`, `Rename`, `Star`, `Delete`).
  - Full keyboard navigation (`↑`/`↓`, `Enter`, `Space`, `F2`, `i`, `Delete`/`Backspace`, `Cmd/Ctrl+A`, `Esc`) and right-hand **File Inspector** slide-over drawer (metadata, SHA-256 copy, E2EE PQ fingerprint & ready-to-run `0x40 decrypt --object-key ...` CLI command).
  - Visual **Move / Copy Modal** (`POST /api/files/copy` with CoW object copy & quota enforcement) and **Inline Text / Markdown / Code Editor** (`PUT /api/files/:id/content`, saves automatic CoW version snapshot on edit, `Cmd/Ctrl+S`, `←`/`→` file stepping in Preview).
  - Non-blocking **Undo Toast** for single & batch soft-deletes and a unified Vercel-style **`ConfirmDialog`** replacing all native `window.confirm()` / `alert()` popups.
  - Recursive drag-and-drop folder uploads (`webkitGetAsEntry`) with a bounded 3-worker concurrent upload queue and OS-aware `⌘V`/`Ctrl+V` hints.
- **Spotlight Operator Search & SHA-256 Duplicate Inspector**:
  - Upgraded `/api/files/search` (`?q=...&limit=50`) with multi-word AND matching, folder results, and Spotlight operators (`type:pdf|image|video|audio|doc|archive|code`, `>10mb`/`<1gb`, `is:e2ee`, `is:starred`, `in:<folder>`), wired to debounced `AbortController` requests and quick filter chips in `⌘K`.
  - New `GET /api/files/duplicates` endpoint and **Duplicate Files Modal** (accessible from Spotlight and sidebar Storage Widget) identifying exact SHA-256 duplicates, reclaimable bytes, and 1-click safe trashing of extras.
- **100% Self-Hosted Typography & Privacy**:
  - Bundled `@fontsource/inter` and `@fontsource/jetbrains-mono` directly into the SPA build, removing external Google Fonts CDN calls so air-gapped & LAN deployments stay fully private under strict first-party CSP.

### Fixed
- **Chunked Upload Rate Limit**: Moved chunk upload endpoints (`/api/files/uploads/*`) off the 100 req/min general API limiter onto a dedicated `2000 req/min` limiter so multi-gigabyte uploads never hit HTTP 429.
- **WebDAV S3 GET Amplification (`O(1)` Streaming)**: Replaced per-`Read()` range re-opening in `internal/webdav` with a persistent decrypted stream reader (cutting a 500 MB WebDAV download from ~8,192 S3 `GetObject` calls down to 1 stream) and added `OC-Checksum` / `X-OC-Mtime` headers.
- **Storage Stats Query & Composite Indexes**: Collapsed `GetStorageStats` from 7 sequential scans into a single SQL aggregate query and added composite PostgreSQL indexes on `(user_id, deleted_at, virtual_path)` and `(user_id, deleted_at, sha256)`.
- **Security & Operational Hardening**:
  - Rate-limited `POST /api/auth/2fa/disable` and consumed backup codes when used to disable 2FA.
  - Preserved PAT and 2FA backup-code verification seamlessly across `ENCRYPTION_KEY` rotations via `ENCRYPTION_KEY_PREVIOUS` HMAC fallback.
  - Extended `JanitorService` to sweep abandoned `/tmp/0x40-uploads` chunk directories older than 24h.
  - Exposed `X-0x40-E2EE`, `X-0x40-PQ-Fingerprint`, and `X-0x40-Object-Key` headers in CORS and `object_key` on E2EE file JSON responses.
  - Fixed Unicode/Cyrillic/CJK folder path validation (`isValidPath`), `/favourites` nested folder opening, `PUID`/`PGID` startup speed in `backend/entrypoint.sh` (removed boot-time recursive `chown -R`), and WCAG AA contrast for `--text-tertiary`.

---

## [2.3.0] - 2026-12-13

Resilience, honest Post-Quantum Cryptography (`X25519 + ML-KEM-768`), Argon2id password hardening, Copy-on-Write file versioning, instant O(1) key rotation, and zero vendor lock-in (`0x40 rescue` & `0x40-migrate`) — still with `+0` extra containers, `+0` extra npm dependencies, and `+0` extra sidebar icons.

### Added
- **Honest Post-Quantum Hybrid KEM (`X25519 + ML-KEM-768`, Go 1.26 stdlib `crypto/mlkem`)**:
  - Zero third-party crypto dependencies; compact offline key format (`0x40_pqpub_...` / `0x40_pqsec_...`, 106-byte private seed) with RFC 5869 HKDF-SHA256 hybrid combiner.
  - **PQ Disaster Recovery Manifest (`_0x40/manifest.enc`)**: Single ~1.2 KiB hybrid envelope seals the gzip-compressed directory tree and all KEK epochs in S3/local storage (auto-synced every 6 hours and on-demand from Admin → **Crypto & Maintenance**).
  - **Offline `0x40 rescue` Decryptor (`cli/`)**: Reconstructs the entire human-readable directory hierarchy and verifies every file's SHA-256 directly from S3/local ciphertext with **zero PostgreSQL and zero running server**.
  - **Offline-Key PQ Drop-Boxes**: Attach an offline `0x40_pqpub_...` key to any Drop-Box; anonymous uploads are encrypted on-the-fly with `0X40V2` `FlagE2EE | FlagExtHeader` TLV encapsulation (`0x40 decrypt` / `0x40 get --pq-key`). Even a full VPS compromise cannot decrypt received files.
- **Instant O(1) Key Rotation & Master Key Re-Wrap**:
  - Two-tier `KeyRing` (`encryption_keys`) allows 1-click live active KEK epoch rotation (`KEKID++`) with zero downtime and zero S3 re-uploads.
  - Swapping `ENCRYPTION_KEY` in `.env` with `ENCRYPTION_KEY_PREVIOUS` automatically re-wraps all stored KEKs and encrypted TOTP secrets in milliseconds on startup.
- **Copy-on-Write File Versioning (`file_versions`)**:
  - Automatic CoW snapshots on overwrite (Web UI, Chunked Upload, WebDAV `PUT`, `0x40 sync`/`put`) preserving file IDs, stars, and active share links; configurable per-file cap (`max_versions_per_file`, default `10`).
  - O(1) version restore, version download, and version deletion via Web UI (**Version History** modal), API (`/api/files/:id/versions`), and CLI (`0x40 versions` / `0x40 restore`).
- **Background Janitor & Orphaned Storage GC**:
  - Periodic + on-demand Admin **Dry Run / Run Janitor** (`/api/admin/maintenance/janitor`) enforcing configurable `trash_retention_days` (default `30`), sweeping unreferenced objects under `users/` and `thumbs/` after a 24h safety grace period (never touching `_0x40/`), and pruning expired sessions/tokens.
- **Raw-Ciphertext `Local ↔ S3` Storage Migrator (`0x40-migrate`)**:
  - Bundled directly in the backend image (`/app/0x40-migrate`) to stream raw `0X40V2` ciphertext concurrently between Local Disk and any S3 backend with idempotent resume, size verification, `--dry-run`, optional `--delete-source`, and `--update-db` — without ever requiring `ENCRYPTION_KEY`.

### Security
- **Argon2id Password Hashing (RFC 9106 / OWASP)**:
  - Migrated user accounts, share link passwords, and Drop-Box passwords from `bcrypt` to memory-hard **Argon2id** (`m=65536` / 64 MiB, `t=3`, `p=1`, 128-bit salt, bounded concurrency semaphore, 1024-byte password cap lifting bcrypt's 72-byte limit) with an Argon2id login timing-oracle guard.
  - Existing `bcrypt` hashes remain 100% compatible and are transparently upgraded to Argon2id on the user's next successful login.

---

## [2.2.0] - 2026-12-13

Native OS drive mounting via WebDAV, scoped Personal Access Tokens, and a zero-dependency standalone Go CLI (`0x40`) — with `+0` extra containers and `+0` extra sidebar icons.

### Added
- **Scoped Personal Access Tokens (`0x40_pat_*`)**:
  - Manage scoped API tokens in `/settings` → **API & WebDAV** (`/api/auth/tokens`) with granular scopes (`files:read`, `files:write`, `shares:write`, `dav:read`, `dav:write`) and optional expiration.
  - Plaintext tokens are displayed once on creation and stored exclusively as `HMAC-SHA256` hashes keyed by an `HKDF-SHA256` subkey (`pat-pepper`), verified in constant time.
  - Defense-in-depth `SessionOnlyMiddleware` & `RequireScope` middleware strictly prohibit PATs from accessing `/api/auth/2fa/*`, `/api/auth/change-password`, `/api/auth/sessions*`, `/api/auth/tokens*`, or `/api/admin/*`.
- **Embedded WebDAV Gateway (`/dav/`)**:
  - Mount `0x40-cloud` natively as a drive in macOS Finder, Windows Explorer, Linux GNOME/Dolphin, iOS Files, Obsidian, and `rclone` over Caddy HTTPS (`flush_interval -1`).
  - Authenticates strictly via HTTP Basic Auth using a Scoped PAT (`dav:read` / `dav:write` — main account password is never accepted) with per-IP Redis failed-auth rate limiting and per-user isolated lock namespaces.
  - O(1) memory `Seek`/`Read` over `0X40V2` encrypted files via a 256 KiB sliding decrypted range window (supporting HTTP `Range 206` over WebDAV) and transparent on-the-fly encryption on `PUT` directly to Local or S3.
- **Standalone Static Go CLI (`0x40`)**:
  - Pure Go standard library (`cli/`, zero external dependencies, ~5.9 MiB static binary), cross-compiled in GitHub Releases for `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, and `windows/amd64`.
  - Commands: `login`, `whoami`, `ls`, `mkdir`, `put` (resumable chunked uploads >5 MiB + Unix stdin piping `pg_dump db | 0x40 put - /backups/db.sql --share --ttl 1h --burn`), `get`, `rm`, `share`, and `sync` (SHA-256 delta sync with `--delete` and `--dry-run`).

### Fixed
- Pinned `actions/setup-go` in `ci.yml` and `release.yml` to `go-version: "1.26"` (latest `1.26.x` security patch release) so `govulncheck ./...` passes cleanly in CI.

---

## [2.1.0] - 2026-12-13

Zero-friction sharing, encrypted write-only file requests, instant clipboard uploads, and a frameless photo timeline & lightbox — with `+0` extra containers and `+0` extra sidebar icons.

### Added
- **Encrypted Write-Only Drop-Boxes (File Requests)**:
  - Create write-only upload links targeting any virtual folder (`/api/dropboxes`, managed in `/shared` under the **Drop-Boxes** tab or directly from any folder row).
  - Public upload portal (`/drop/:token`) with drag-and-drop multi-file queue, optional password unlock (rate-limited, signed `HttpOnly` `dropbox_access_<token>` cookie), optional sender name, per-file size cap, atomic total size & file count limits, expiry, and pause/resume controls.
  - Every uploaded file is MIME-sniffed, sanitized, encrypted on-the-fly with `0X40V2` AES-256-GCM straight into Local or S3, and thumbnailed asynchronously — uploaders never see existing folder contents.
- **Burn-After-Read Self-Destructing Shares**:
  - Toggle **Burn after read** in `ShareModal` to enforce `limit = 1`, disable online previews (`allow_preview = false`, `Accept-Ranges: none`), and atomically delete the share link immediately after the single download completes.
- **`Ctrl+V` Instant Clipboard Upload + 1-Click Share Toast**:
  - Paste screenshots or copied files anywhere in `/dashboard`, `/storage`, or `/images` (safely ignored inside text inputs) for immediate encrypted upload with a non-intrusive toast offering a **Copy Share Link (24h)** button (public links are created only on explicit click).
- **Photo Timeline & Lightbox Gallery (`/images`)**:
  - Frameless lazy-loaded thumbnail grid grouped cleanly by Month & Year (up to 500 images).
  - Full-screen `PhotoLightbox` with preloaded adjacent images, keyboard navigation (`←` / `→`, `Esc`, `S` star, `L` share, `I` metadata drawer, `+`/`-`/`0` zoom), touch swipe, and HEIC support.

### Security
- Enforced `PreflightUpload` + `http.MaxBytesReader` body cap *before* multipart parsing on public Drop-Box uploads to prevent unauthenticated disk/memory DoS.
- Patched upstream Go module vulnerabilities (`pgx/v5` **GO-2026-5004**, `quic-go` **GO-2026-5676** / **GO-2025-4233**), bringing both `govulncheck ./...` and `npm audit --omit=dev` to **0 vulnerabilities**.
- Streamlined CI (`ci.yml`) and moved edge multi-arch container publishing to manual `workflow_dispatch`.

---

## [2.0.0] - 2026-12-13

Complete architectural, cryptographic, and operational overhaul of 0x40 Cloud into a zero-trust personal cloud & S3 file gateway.

### Added
- **Pluggable Local & S3-Compatible Object Storage**:
  - Unified storage abstraction supporting Local Disk (`STORAGE_BACKEND=local`) and any S3-compatible provider (`STORAGE_BACKEND=s3`), including **AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud Object Storage, Selectel**, and custom S3 endpoints.
  - All files and thumbnails are encrypted with AES-256-GCM *before* leaving the server and stored under opaque UUID keys (`users/<uid>/<uuid>.enc`).
- **Frozen `0X40V2` Streaming Envelope Encryption Format**:
  - Per-file cryptographically random 256-bit Data Encryption Key (DEK) wrapped by the derived Master Key-Encrypting-Key (KEK) in a 128-byte authenticated stream header.
  - Fixed 64 KiB chunked AES-256-GCM encryption with deterministic chunk-bound nonces and constant-memory streaming.
  - Full-header Additional Authenticated Data (AAD) cryptographically binding header metadata, `kek_id` (key rotation identifier), `ext_header_len` / TLV extension hook (for v2.3 post-quantum hybrid KEK wrapping), object storage key, and chunk sequence numbers.
  - `HKDF-SHA256` domain separation deriving isolated 256-bit keys from `ENCRYPTION_KEY` for `file-kek`, `totp-secret`, `backup-pepper`, and `manifest` contexts.
- **Resumable Chunked Uploads & Authenticated HTTP Range Streaming**:
  - Multi-gigabyte chunked upload sessions with status resume and configurable single-file size limits (5 GiB default).
  - Constant-memory `HTTP 206 Partial Content` Range decryption for instant video and audio seeking over both local disk and S3 (`GetRange`).
- **Server-Side Encrypted Thumbnails & Rich Inline Previews**:
  - Encrypted thumbnail generation for images alongside inline previews for images (including HEIC), video, audio, PDF, Markdown, DOCX, and XLSX files.
  - Folder hierarchy, recursive folder ZIP streaming, batch move/delete/restore/download actions, trash & restore, and starred items.
- **Two-Factor Authentication (TOTP), Stateful Sessions & Admin Panel**:
  - RFC 6238 TOTP 2FA with QR enrollment, challenge-token login flow, replay protection, and HMAC-SHA256 keyed one-time recovery backup codes.
  - PostgreSQL + Redis session tracking with active device listing, individual/global session revocation, and session invalidation on password change.
  - Admin panel (`/api/admin/*`) with per-user quota management, account activation/deactivation, global upload limits, and one-click registration lockdown.
- **Upgraded Public Sharing**:
  - Share single files or entire folders (with recursive ZIP download) via high-entropy tokens.
  - Optional password protection (`HttpOnly` share-scoped cookie), expiration timestamps, atomic download-count limits, and preview toggle (`allow_preview`).
- **Automatic HTTPS Reverse Proxy (Caddy 2.9)**:
  - Production `Caddyfile` with automatic Let's Encrypt / ZeroSSL TLS provisioning, HTTP/3 (QUIC), TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768`), HSTS, Content-Security-Policy (CSP), and unbuffered streaming (`flush_interval -1`).
- **Interactive Management TUI (`0x40-cloud`) & One-Command Installer**:
  - Charmbracelet `huh` terminal dashboard for container health checks, S3 provider presets, domain/HTTPS configuration, secret rotation, quota editing, and registration toggle.
  - Interactive `install.sh` generating strong random secrets and enforcing strict host file permissions (`chmod 600 .env`, `chmod 700 ./backend/storage`).
- **CI/CD, Multi-Arch Builds & Open-Source Governance**:
  - Multi-arch Docker builds (`linux/amd64`, `linux/arm64`) with native Go cross-compilation (`--platform=$BUILDPLATFORM`).
  - GitHub Actions CI (`ci.yml`), edge container publishing (`docker-publish.yml`), SemVer release automation with standalone `0x40-cloud-management` binaries & `SHA256SUMS.txt` (`release.yml`), Dependabot, and community templates.

### Security
- **Zero Exposed Internal Ports**: Isolated PostgreSQL 16, Redis 7, Backend, and Frontend onto the internal `0x40-network` Docker bridge; only Caddy binds host ports `80` and `443`.
- **Mandatory Strong Secrets**: Replaced weak Compose defaults with `${VAR:?required}` assertions, PostgreSQL `scram-sha-256` auth, Redis `--requirepass` + `REDISCLI_AUTH` healthchecks, and startup validation rejecting missing or weak `ENCRYPTION_KEY` / `JWT_SECRET`.
- **TOTP Replay Protection & Hardened Backup Codes**: Prevented reuse of TOTP tokens within their active time-step window and keyed backup codes with `HKDF-SHA256` (`backup-pepper`) + `HMAC-SHA256` constant-time verification.
- **Login Timing-Oracle Defense**: Executed constant-time dummy `bcrypt` verification on unknown accounts to prevent username/email enumeration via response timing.
- **Atomic First-Admin Lock**: Serialized initial account creation at the database level so concurrent bootstrap registrations cannot race for admin privileges.
- **Browser & API Hardening**: Added `Sec-Fetch-Site` CSRF guard on state-changing routes, hardened Content-Security-Policy (CSP) and security headers, strict CORS origin allow-listing, path-traversal sanitization, and rate limiting across auth and public share unlock endpoints.
- **Unprivileged Containers**: Backend runs as non-root UID `1000` (`su-exec`); Frontend serves static assets via unprivileged Nginx on port `8080`.

### Changed
- Upgraded backend runtime to **Go 1.26** and frontend to **React 19 + TypeScript 5 + Vite 7**.
- Separated `main` branch container builds (`:edge`, `:sha-<short>`) from immutable SemVer release tags (`:v2.0.0`, `:v2.0`, `:v2`, `:latest`) and added `${IMAGE_TAG:-latest}` pinning in `docker-compose.yml`.

---

## [1.0.0] - 2025-06-01

Initial public release of 0x40 Cloud (legacy v1 — end of life; upgrade to v2.0.0).

### Added
- Initial self-hosted cloud storage prototype with local disk file uploads, downloads, folders, trash, favorites, and basic file search.
- Basic JWT authentication, PostgreSQL metadata store, React + Vite web dashboard, Docker Compose stack, and early `0x40-cloud` terminal management utility.

[Unreleased]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/Dreamer0iQ/0x40-cloud/releases/tag/v1.0.0
