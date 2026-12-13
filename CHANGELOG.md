# Changelog

All notable changes to **0x40 Cloud** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

Planned roadmap themes for upcoming v2.x releases:

### Planned for `v2.1.0` — File Experience & Productivity
- Command Palette (`⌘K` / `Ctrl+K`) and keyboard-first navigation across folders, recent items, and actions
- Deep search & filtering by folder, MIME type, size, date, and starred status
- Inline text/code viewer & editor with syntax highlighting
- WebP/AVIF thumbnail pipeline and smoother drag-and-drop / multi-select workflows

### Planned for `v2.2.0` — Operations, Observability & Key Lifecycle
- Prometheus `/metrics` endpoint and ready-to-use Grafana dashboard
- Non-destructive multi-KEK rotation CLI using the `0X40V2` `kek_id` header field
- Automated encrypted migration & backup tooling (`local` ↔ `s3`, `s3` ↔ `s3`)
- Admin audit log stream and OIDC / SSO authentication foundation

### Planned for `v2.3.0` — Hybrid Post-Quantum & Zero-Knowledge Sharing
- Hybrid `X25519+ML-KEM-768` KEK encapsulation via the frozen `0X40V2` TLV extension header (`ext_header_len`)
- Optional client-side WebCrypto zero-knowledge public share links (fragment-key decryption in browser)
- Lightweight WebDAV / S3 read-write gateway bridge for desktop & mobile sync clients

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
