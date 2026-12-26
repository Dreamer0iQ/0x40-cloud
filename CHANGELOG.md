# Changelog

All notable changes to **0x40 Cloud** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [2.13.1] - 2026-12-25

Post-`v2.13.0` deep-audit hardening release addressing 11 Medium and 7 Low security, concurrency, and supply-chain findings across Docker Compose & installer digest pinning, narrowed Caddy `/32` `GIN_TRUSTED_PROXIES`, strict `Authorization` header precedence, atomic Passkey `sign_count` CAS anti-clone enforcement, atomic passwordless user creation & targeted user column updates, per-UID private `TEMP_UPLOAD_DIR` confinement, pure-TS FIPS 180-4 SHA-384 WASM SRI fallback & immutable worker SRI, bounded streaming browser previews, WASM JS-boundary validation & panic recovery, PQ `v2` KEM downgrade & Zstd trailing-data guards, webhook/ntfy URL credential rejection & redaction, scoped `0x40-migrate --update-db`, O(1) `StatInfo` manifest status, CLI `sync` `If-Match` `412` delete protection & `rm` terminal ANSI sanitization, and runbook consistency.

> **Upgrading / Breaking Notes**
> - **Optional immutable digest pinning for 0x40 Cloud images (`image-digests.env`)**: Tagged GitHub Releases now attach a checksummed, SLSA-attested `image-digests.env` file containing `@sha256:` digests for `backend`, `frontend`, `aio`, and `management`. `docker-compose.yml`, `docker-compose.aio.yml`, and the `/usr/local/bin/0x40-cloud` wrapper honor optional `BACKEND_IMAGE_DIGEST`, `FRONTEND_IMAGE_DIGEST`, `AIO_IMAGE_DIGEST`, and `MANAGEMENT_IMAGE_DIGEST` entries in `.env` (populated automatically by `install.sh`, with local `RepoDigests` fallback for `MANAGEMENT_IMAGE_DIGEST`).
> - **Narrowed multi-container `GIN_TRUSTED_PROXIES` default (`172.28.40.10/32`)**: `docker-compose.yml` now assigns `0x40-edge` a configurable IPAM subnet (`EDGE_SUBNET=172.28.40.0/24`) and pins bundled Caddy to `CADDY_EDGE_IP=172.28.40.10`, narrowing `backend`'s default `GIN_TRUSTED_PROXIES` from broad RFC1918 ranges to `127.0.0.1/8,::1/128,${CADDY_EDGE_IP:-172.28.40.10}/32`. If `172.28.40.0/24` overlaps your LAN/VPN, override `EDGE_SUBNET` and `CADDY_EDGE_IP` in `.env` (or recreate the existing `0x40-edge` network via `docker compose down && docker compose up -d` on upgrade).
> - **No silent cookie fallback on explicit `Authorization` headers**: Requests supplying an invalid, expired, or malformed `Authorization` header now fail closed with `401 Unauthorized` even if a valid `auth_token` session cookie is also present.
> - **Webhook / ntfy URLs reject embedded credentials (`user:pass@`)**: Configure webhook secrets or ntfy tokens via their dedicated secret fields rather than embedding credentials in URL userinfo; legacy stored URLs have userinfo redacted in settings responses and admin audit logs.

### Security
- **Supply-Chain Image Digest Pinning & Safe Proxy Forwarding (`docker-compose.yml`, `docker-compose.aio.yml`, `.github/workflows/release.yml`, `install.sh`)**:
  - Added optional `@sha256:` digest suffix support (`BACKEND_IMAGE_DIGEST`, `FRONTEND_IMAGE_DIGEST`, `AIO_IMAGE_DIGEST`, `MANAGEMENT_IMAGE_DIGEST`) across Compose manifests and the `/usr/local/bin/0x40-cloud` Docker-socket wrapper.
  - Updated `release.yml` to capture multi-arch digests from `docker-release` and assemble, SHA-256 checksum, SLSA-attest, and publish `image-digests.env` on GitHub Releases; updated `install.sh` to strictly validate every line of `image-digests.env` (never `source`ing untrusted content) with local `RepoDigests` fallback for `MANAGEMENT_IMAGE_DIGEST`.
  - Replaced `-e "${_pvar}=${!_pvar}"` with `-e "${_pvar}"` in `install.sh` and the generated `/usr/local/bin/0x40-cloud` wrapper so proxy credentials never leak into `ps aux` / `/proc/PID/cmdline`.
- **Narrowed `GIN_TRUSTED_PROXIES` on `0x40-edge` (`docker-compose.yml`, `.env.example`, `backend/.env.example`)**:
  - Assigned `0x40-edge` an explicit IPAM subnet (`${EDGE_SUBNET:-172.28.40.0/24}`) and Caddy static IP `${CADDY_EDGE_IP:-172.28.40.10}`, restricting `backend`'s default `GIN_TRUSTED_PROXIES` to loopback plus Caddy's exact `/32` so sibling containers cannot spoof `X-Forwarded-For`.
- **Auth Middleware, Passkey CAS Anti-Clone & Atomic User Mutations (`backend/`)**:
  - Fixed `authMiddleware` so explicit `Authorization` headers (invalid/expired Bearer JWTs or malformed schemes) fail closed with `401` instead of silently falling back to `auth_token` cookies.
  - Added atomic `UpdateCredentialJSONAtomic` compare-and-swap on Passkey `sign_count` updates to detect and block concurrent replay/counter-downgrade races (`auth.passkey.clone_warning`).
  - Added atomic single-statement `CreatePasswordless` (`has_local_password = false`) and targeted `UpdateColumns` user updates across auth and OIDC flows to eliminate create+update race windows and prevent clobbering concurrent user column updates.
- **Cryptography, Upload Staging, Notifications & WASM Hardening (`backend/`, `frontend/`)**:
  - Added `DecapsulateHybridMinVersion` so `v2` `0X40PQEN` envelopes reject `v1` inner KEM ciphertexts fail-closed, and rejected unread trailing decrypted/non-zstd bytes after Zstd EOF (`ErrTrailingData`).
  - Rejected opt-in legacy pipe-delimited Drop-Box receipt verification whenever any variable string field contains `|` to block delimiter-smuggling attacks.
  - Changed default `TEMP_UPLOAD_DIR` to per-UID `0x40-uploads-<uid>` and enforced pre/post-creation `Lstat`, owner-UID, non-symlink, and `0700` checks (`ensurePrivateTempUploadDir`).
  - Rejected embedded `user:pass@` credentials in webhook/ntfy URLs and redacted legacy embedded userinfo from settings responses and admin audit logs.
  - Added a zero-dependency pure-TypeScript FIPS 180-4 SHA-384 fallback (`src/utils/sha384.ts`) so runtime `0x40-crypto.wasm` SHA-384 SRI stays enforced even when `crypto.subtle` is absent on plain HTTP, and locked `wasm.worker.ts` to compile-time `BUILD_WASM_BINARY_SRI` (removing `postMessage` override capability).
  - Hardened `backend/cmd/wasm-crypto` with strict JS argument type/bounds checks and `safeJSFunc` panic recovery across all exported `Ox40Crypto` entry points.
- **CLI Optimistic Delete Preconditions & Terminal Sanitization (`cli/`)**:
  - Updated `0x40 sync` (`--delete` and superseded-copy cleanup) to send `If-Match` / `X-Expected-SHA256` via `DeleteFileIfMatchContext`, warning cleanly and skipping concurrently modified remote files on HTTP `412 Precondition Failed`.
  - Wrapped `0x40 rm` terminal output (file/folder paths, IDs, and directory errors) in `sanitizeTerminalString` to strip C0/C1 ANSI escape sequences while keeping raw values in `--json` output.

### Changed & Fixed
- **Storage Migration, O(1) Manifest Stat, EXIF UTF-8, Redis Lock Lua & Bounded Previews (`backend/`, `frontend/`)**:
  - Scoped `0x40-migrate --update-db` strictly to `report.VerifiedSourceKeys` in 500-key batches so unverified keys are never switched in the database.
  - Added `StatInfoProvider` (`StatInfo`) on local and S3 backends so `crypto_service` reads `_0x40/manifest.enc` size and timestamp in O(1) (`Lstat`/`HeadObject`) without listing `_0x40/`.
  - Fixed JPEG EXIF `CameraMake`/`CameraModel` truncation to respect UTF-8 rune boundaries and sanitize invalid/control bytes.
  - Hardened Redis WebDAV lock Lua value parsing to fail closed on malformed or truncated lock records.
  - Added `readResponseBounded` in `frontend/` previews to enforce byte caps both upfront via `Content-Length` and incrementally on chunked streams (`PREVIEW_TOO_LARGE`).
- **Version Sync & Operational Docs Alignment**:
  - Aligned ForwardAuth onboarding-only step-up semantics across `docs/disaster-recovery.md` and `docs/README.md`, documented digest pinning, narrow `GIN_TRUSTED_PROXIES`, and the pure-TS SHA-384 SRI fallback across `README.md`, `SECURITY.md`, `.env.example`, `backend/.env.example`, and `docs/reverse-proxy.md`, and bumped all release versions/templates to `v2.13.1`.

---

## [2.13.0] - 2026-12-24

Encrypted S3 staging chunks (`upload-chunk-staging-v1`, zero plaintext ever touching S3), atomic `REPEATABLE READ` + `UNION ALL` orphan GC snapshots & immediate `MultipartForm.RemoveAll()` cleanup, atomic single-transaction Burn-After-Read consume+delete with post-stream ZK blob deletion, `S3_CHECKSUM_MODE=when_required` compatibility & honest `0x40-migrate` multipart SHA-256 stream-back verification, CRIME/BREACH-safe `0X40RMV2` rescue manifests & RFC 5869 `info`-bound PQ hybrid combiner `v2` (with `v1` decrypt compatibility), auto-KEK rotation (`KEKID++`) + immediate `SyncManifest` after `RotateActiveKEK`, OIDC `prompt=login&max_age=0` + `auth_time` step-up (`StepUpVerifiedAt`), PAT scope enforcement (`shares:write` + `files:read`/`files:write`), honest direct local-file `#key=` ZK share uploads, Drop-Box 4096-byte minimum billing / default `MaxFiles=1000` / non-blocking `client_asserted` hash verification, real `actor_id` in crypto admin audit logs, `bisync` `If-Match` `412` conflict handling + incremental state + paginated `GET /api/files`, SQLite WAL concurrent readers on modern `modernc.org/sqlite`, and `0x40-cloud` TUI `system_settings` precedence notices.

> **Upgrading / Breaking Notes**
> - **S3 checksum compatibility (`S3_CHECKSUM_MODE=when_required`)**: Defaults to `when_required` for Cloudflare R2, Backblaze B2, Yandex Cloud, Selectel, Ceph, and MinIO compatibility (set `S3_CHECKSUM_MODE=required` to enforce AWS SDK v2 request checksums unconditionally).
> - **Zero plaintext on S3 (encrypted staging chunks)**: Shared-storage chunked uploads (`> 5 MiB` in S3+Redis mode) are now encrypted per chunk (`AES-256-GCM`, HKDF subkey `upload-chunk-staging-v1`, AAD-bound to the staging object key) before writing to S3.
> - **Least-privilege combined PAT scopes (`files:read`/`files:write` + `shares:write`)**: Creating/listing file & folder shares requires **`files:read` + `shares:write`** (`0x40 share`); creating `#key=` ZK shares and creating/listing/toggling Drop-Boxes requires **`files:write` + `shares:write`** (`files:write` implies `files:read`, so `0x40 put --share` works with `files:write` + `shares:write`); `shares:write` alone permits only revoking known share/Drop-Box tokens (`DELETE`).
> - **Fail-closed OIDC & ForwardAuth step-up (`StepUpVerifiedAt`)**: Passwordless OIDC accounts (`has_local_password=false`) now send `prompt=login&max_age=0` and **strictly require** a fresh ID-token `auth_time` claim (≤ 10m; failing closed if omitted or stale). Header-only ForwardAuth stamps `StepUpVerifiedAt` only during initial 10-minute account onboarding (failing closed on repeat `/forward-login` or aged accounts — set a local password in **Settings → Profile & Password** or use OIDC with `auth_time` for recurring step-up).
> - **Drop-Box quota & file-count safeguards**: Drop-Boxes enforce `4096`-byte minimum billing per upload and default to `MaxFiles=1000` when no explicit cap is set.
> - **Rescue manifest `0X40RMV2` & PQ hybrid combiner `v2`**: `_0x40/manifest.enc` upgrades to CRIME/BREACH-safe `0X40RMV2` (uncompressed KEK header + streaming keyset-paginated gzipped metadata) and new PQ encapsulations use the RFC 5869 `info`-bound `v2` combiner; upgrade your offline `0x40` CLI to `v2.13.0` before running `0x40 rescue` or `0x40 decrypt` against newly generated manifests or Drop-Box objects (`v2.13.0` remains backward compatible with legacy `v1` manifests and `v1` ciphertexts).
> - **Auto-KEK rotation & immediate manifest sync**: Rotating `ENCRYPTION_KEY` via `ENCRYPTION_KEY_PREVIOUS` automatically generates and activates a new storage KEK (`KEKID++`) and triggers an immediate startup `SyncManifest`; `RotateActiveKEK` (`POST /api/admin/crypto/rotate-kek`) likewise triggers immediate `SyncManifest` when PQ recovery is configured.

### Security
- **Encrypted S3 Staging Chunks (`backend/`)**:
  - Encrypted shared-storage chunked upload staging chunks (`> 5 MiB` in S3+Redis mode, `_0x40/upload-chunks/...`) with per-chunk `AES-256-GCM` under dedicated `HKDF-SHA256` subkey `upload-chunk-staging-v1` (AAD-bound to the staging object key) before writing to S3 — guaranteeing zero plaintext bytes ever touch S3.
- **Cryptography & Rescue Manifest `v2` (`backend/`, `cli/`)**:
  - Upgraded the PQ disaster recovery manifest inside `_0x40/manifest.enc` to CRIME/BREACH-safe `0X40RMV2` (separating an uncompressed KEK header from streaming keyset-paginated gzip-compressed metadata without loading the entire database into RAM), with safe normalized trashed version paths (`/_Trash/<id8>_<name>`).
  - Upgraded hybrid `X25519 + ML-KEM-768` encapsulation to the RFC 5869 `info`-bound PQ hybrid combiner `v2` while preserving full `v1` decrypt backward compatibility across backend, WASM, and `0x40` CLI.
  - Added automatic active KEK rotation (`KEKID++`) + immediate startup `SyncManifest` upon `ENCRYPTION_KEY` rotation, plus immediate `SyncManifest` execution after `RotateActiveKEK` so `_0x40/manifest.enc` captures new KEK epochs right away.
  - Recorded client-submitted plaintext digests on client-encrypted PQ Drop-Box uploads with non-blocking `client_asserted` hash verification status (keeping `File.SHA256` empty so anonymous uploaders cannot poison integrity checks).
- **Atomic GC, Immediate Multipart Cleanup & Single-Transaction Burn-After-Read (`backend/`)**:
  - Wrapped `FindExistingReferencedKeys` in an atomic `REPEATABLE READ` read-only transaction using a single `UNION ALL` snapshot across `files`, `file_versions`, and `shared_files` to eliminate version-restore deletion races during orphan garbage collection.
  - Added immediate `MultipartForm.RemoveAll()` cleanup across all upload handlers so multipart spill files do not linger in `TEMP_UPLOAD_DIR` between Janitor sweeps.
  - Hardened Burn-After-Read to perform atomic single-transaction consume+delete prior to byte 1 with post-stream ZK ciphertext blob deletion.
- **Auth, PAT Scopes, Step-Up, Drop-Box Limits, Audit `actor_id` & Honest Browser E2EE (`backend/`, `frontend/`)**:
  - Enforced least-privilege combined PAT scopes: `files:read` + `shares:write` for creating/listing file & folder shares, `files:write` + `shares:write` for ZK shares and creating/listing/toggling Drop-Boxes, and `shares:write` for revoking known tokens.
  - Upgraded passwordless OIDC step-up to send `prompt=login&max_age=0`, strictly require a fresh ID-token `auth_time` (failing closed when omitted or stale), and persist `StepUpVerifiedAt`; restricted header-only ForwardAuth `StepUpVerifiedAt` strictly to initial 10-minute account onboarding (blocking repeat `/forward-login` and logout+re-login bypasses) and wired OIDC-aware step-up recovery banners across Admin and all Settings flows.
  - Enforced Drop-Box `4096`-byte minimum billing per upload and default `MaxFiles=1000`.
  - Recorded the authenticated administrator's real `actor_id` and IP in crypto admin audit log entries (`RotateKEK`, `SetPQRecoveryPublicKey`, `SyncManifest`, `RunJanitor`).
  - Implemented direct local-file `#key=` Zero-Knowledge share uploads in the browser via `0x40-crypto.wasm` and aligned all Web UI cryptography copy honestly to the browser-WASM vs. offline CLI threat boundary.

### Added & Changed
- **S3 Compatibility & Honest Migration Verification (`backend/`, `.env.example`)**:
  - Added `S3_CHECKSUM_MODE=when_required` default (compatible with Cloudflare R2, Backblaze B2, Yandex Cloud, Selectel, Ceph, and MinIO; optional `required`) across backend S3 config, `0x40-migrate`, `.env.example`, and `backend/.env.example`.
  - Hardened `0x40-migrate` to stream back and SHA-256-verify multipart S3 objects before `--delete-source` removes any source object.
- **CLI `bisync`, SQLite WAL Concurrency & Management TUI (`cli/`, `backend/`, `management/`)**:
  - Upgraded `0x40 bisync` and backend direct + chunked (`> 5 MiB`) upload, text-edit, and delete endpoints with `If-Match` / `If-None-Match: *` `412 Precondition Failed` conflict handling, incremental state persistence, and paginated `GET /api/files` enumeration.
  - Enabled SQLite WAL concurrent readers on modern `modernc.org/sqlite` with `ReadOnly` snapshot transactions for single-container AIO deployments.
  - Added a `system_settings` precedence notice in the `0x40-cloud` host management TUI when viewing or editing `.env` registration/quota defaults, and guarded `ENCRYPTION_KEY_PREVIOUS` rotation so malformed keys are never copied.
- **Documentation, Runbooks & Release Hygiene**:
  - Aligned the Settings password tab label to the exact UI tab name **`Settings → Profile & Password`** across `README.md`, `SECURITY.md`, `docs/sso-oidc-passkeys.md`, and `CHANGELOG.md`.
  - Clarified in `SECURITY.md` and `docs/sso-oidc-passkeys.md` that **ALL** mutating/action `/api/admin/*` routes (including `POST /api/admin/maintenance/janitor` regardless of `dry_run` and `POST /api/admin/notifications/test`) are guarded by `authLimiter`, and all step-up-protected admin routes share `twoFAUserScope` (only step-up verification is bypassed for `dry_run: true`).
  - Clarified in `docs/backup-and-restore.md` that `users/` and `thumbs/` hold immutable `0X40V2` blobs while `_0x40/manifest.enc` is an atomically replaced `0X40PQEN` hybrid-encrypted snapshot.
  - Fixed `.github/PULL_REQUEST_TEMPLATE.md` backend build target scoping (native builds include `-tags embedspa`; `linux/arm64` cross-builds `./cmd/server` & `./cmd/migrate`), updated `CONTRIBUTING.md` and `.github/PULL_REQUEST_TEMPLATE.md` to 14-point `.github/workflows/release.yml` version sync (adding `package-lock.json`), aligned `CHANGELOG.md` `v2.10.0` `### Security` legacy receipt wording with the pre-`v2.10.0` dual-format specification, and bumped release tags/templates to `v2.13.0`.

---

## [2.12.0] - 2026-12-14

End-to-end passwordless SSO (`has_local_password=false`) step-up support across both API and Web UI (`Settings → Security & 2FA`, `Settings → API & WebDAV`, `Settings → Profile & Password`, and `Admin` tabs), live destructive Janitor step-up + `authLimiter` and test-notification rate limiting, Burn-After-Read pre-first-byte fail-closed DB error handling with strict `deadlineTimer` Redis lease fencing, tightened SPA CSP (`frame-src 'self'`), accurate `DROPBOX_ALLOW_LEGACY_V1_RECEIPTS` pre-`v2.10.0` dual-format documentation, Compose-labeled fresh-host AIO restore volumes, and full CI/runbook parity.

> **Upgrading / Breaking Notes**
> - **Passwordless SSO (`has_local_password=false`) end-to-end across API & Web UI**: Passwordless OIDC/ForwardAuth accounts now complete step-up re-authentication across both the API and Web UI (**Settings → Security & 2FA**, **Settings → API & WebDAV**, **Settings → Profile & Password**, and **Admin** tabs) using a fresh 10-minute SSO sign-in (+ live TOTP/backup code when 2FA is enabled) to enable/disable 2FA, set a first local password, enroll/revoke Passkeys, mint PATs, and execute admin/crypto control-plane actions. `POST /api/auth/2fa/disable` accepts `{ password, code }` (or `{ current_password, totp_code }`), omitting the password field for `has_local_password=false`.
> - **Live destructive Janitor step-up & admin rate limiting**: `POST /api/admin/maintenance/janitor` with `dry_run: false` now enforces step-up re-authentication and `authLimiter` (read-only `dry_run: true` remains instant). `POST /api/admin/notifications/test` is also guarded by `authLimiter`.
> - **Tightened SPA CSP (`frame-src 'self'`)**: Removed unneeded `blob:` from `frame-src` across `Caddyfile`, `frontend/vite-project/nginx.conf`, and `backend/internal/spa/spa.go`.
> - **`DROPBOX_ALLOW_LEGACY_V1_RECEIPTS` accurate scope (pre-`v2.10.0`)**: Disabled by default (`false`). Enabling `DROPBOX_ALLOW_LEGACY_V1_RECEIPTS=true` opts into verifying **both** legacy pipe-delimited formats issued before `v2.10.0`: (1) `v2.7.0–v2.9.0` 12-field pipe-delimited `dropbox-receipt-v2:` receipts AND (2) pre-`v2.7` (`v2.6.0–v2.6.3`) 9-field pipe-delimited `dropbox-receipt-v1:` receipts.

### Security
- **Passwordless SSO (`has_local_password=false`) End-to-End API & Web UI Step-Up (`backend/`, `frontend/`)**:
  - Completed end-to-end step-up support for passwordless OIDC/ForwardAuth accounts (`has_local_password=false`) across both API and Web UI (**Settings → Security & 2FA**, **Settings → API & WebDAV**, **Settings → Profile & Password**, and **Admin** tabs), allowing SSO-only users to enable and disable 2FA, set a first local password, enroll and revoke Passkeys, mint PATs, and run admin/crypto control-plane actions via a fresh 10-minute SSO sign-in (+ live TOTP/backup code when 2FA is enabled).
  - Updated `POST /api/auth/2fa/disable` to accept `{ password, code }` (or `{ current_password, totp_code }`), with password omitted for `has_local_password=false` accounts.
- **Admin Operational Endpoint Hardening (`backend/`)**:
  - Enforced mandatory step-up re-authentication and `authLimiter` on live destructive `POST /api/admin/maintenance/janitor` (`dry_run: false`) while keeping read-only `dry_run: true` instant.
  - Placed `POST /api/admin/notifications/test` under `authLimiter`.
- **Burn-After-Read Fail-Closed DB Handling & `deadlineTimer` Fencing (`backend/`)**:
  - Made Burn-After-Read fail closed before byte 1 on database errors and enforced strict pre-expiry `deadlineTimer` Redis lease fencing matching Janitor, upload completion, and manifest sync.
- **Hardened SPA Content-Security-Policy (`Caddyfile`, `frontend/vite-project/nginx.conf`, `backend/internal/spa/spa.go`)**:
  - Tightened SPA CSP to `frame-src 'self'` (removing unneeded `blob:`) identically across multi-container Caddy, standalone frontend Nginx, and AIO embedded SPA responses.

### Changed & Fixed
- **Documentation, Runbooks & Contributor CI Parity**:
  - Fixed `DROPBOX_ALLOW_LEGACY_V1_RECEIPTS` scope and version cutoff across `README.md`, `SECURITY.md`, `.env.example`, `backend/.env.example`, and `CHANGELOG.md` so it accurately documents opting into **both** pre-`v2.10.0` legacy pipe-delimited formats (`v2.7.0–v2.9.0` 12-field pipe-delimited `dropbox-receipt-v2:` receipts and pre-`v2.7` `v2.6.0–v2.6.3` 9-field pipe-delimited `dropbox-receipt-v1:` receipts).
  - Synced `README.md`, `SECURITY.md`, and `docs/sso-oidc-passkeys.md` with complete `v2.12.0` passwordless SSO Web UI/API flows, `POST /api/auth/2fa/disable` payload handling, live Janitor / test-notification hardening, Burn-After-Read `deadlineTimer` fencing & pre-byte-1 DB fail-closed behavior, and `frame-src 'self'` SPA CSP.
  - Updated `docs/backup-and-restore.md` fresh-host AIO restore instructions to guard volume creation with `docker volume inspect` and apply Compose metadata labels (`com.docker.compose.project=0x40-cloud`, `com.docker.compose.volume=0x40_data`) so Compose v2 adopts the restored volume cleanly without warnings.
  - Tightened `CONTRIBUTING.md` and `.github/PULL_REQUEST_TEMPLATE.md` with `CGO_ENABLED=0 GOOS=linux GOARCH=arm64` backend cross-builds, `CGO_ENABLED=0` + cross-platform `go vet ./...` for `cli/` and `management/`, `./internal/webdav` `TestWebDAV_RedisLockHoldHeartbeatRenewal` in the local Redis integration suite, and accurate 13-point `.github/workflows/release.yml` version-sync scope (Go binaries/WASM/crypto manifest metadata, frontend `package.json`/WASM assets, `install.sh`, `.env.example`, `management/Dockerfile`, and `docker-compose*.yml`).
  - Bumped release/image tags and issue template defaults to `v2.12.0`.

---

## [2.11.0] - 2026-12-14

Complete step-up re-authentication across 2FA setup, Passkey revocation, and admin/crypto-admin control-plane actions with passwordless OIDC/ForwardAuth 10-minute fresh SSO support, strict pre-expiry Redis lease fencing, IPv6 `/64` rate-limit aggregation across API/WebDAV/OpenGraph limiters, `DROPBOX_ALLOW_LEGACY_V1_RECEIPTS` runtime opt-in for legacy pipe-delimited receipts, Compose PostgreSQL pool forwarding, cross-platform CLI/management CI builds, 13-point release version sync, and runbook/contributor fixes.

> **Upgrading / Breaking Notes**
> - **Expanded step-up re-authentication (User & Admin/Crypto-Admin)**: `POST /api/auth/2fa/setup`, `POST /api/auth/passkeys/:id/revoke` (and JSON-body `DELETE /api/auth/passkeys/:id` — plaintext password headers are not accepted), and high-privilege admin/crypto-admin routes (`PUT /api/admin/crypto/pq-recovery/public-key`, `POST /api/admin/crypto/manifest/sync`, `POST /api/admin/crypto/rotate-kek`, `PATCH/DELETE /api/admin/users/:id`, `POST /api/admin/users/:id/delete`, `PATCH /api/admin/settings`) now require step-up re-authentication alongside `POST /api/auth/2fa/disable`, `POST /api/auth/change-password`, `POST /api/auth/passkeys/register/begin`, and `POST /api/auth/tokens`. Local-password accounts (`has_local_password=true`) supply `current_password` (+ live TOTP/backup code when 2FA is enabled); passwordless OIDC/ForwardAuth accounts (`has_local_password=false`) satisfy step-up with a fresh SSO sign-in within the last 10 minutes (+ live TOTP/backup code when 2FA is enabled).
> - **Legacy Drop-Box pipe-delimited receipt opt-in (`DROPBOX_ALLOW_LEGACY_V1_RECEIPTS`)**: Disabled by default (`false`). Set `DROPBOX_ALLOW_LEGACY_V1_RECEIPTS=true` only if you need to authenticate legacy pipe-delimited receipts issued before `v2.10.0` (both `v2.7.0–v2.9.0` 12-field pipe-delimited `dropbox-receipt-v2:` receipts and pre-`v2.7` `v2.6.0–v2.6.3` 9-field pipe-delimited `dropbox-receipt-v1:` receipts).
> - **PostgreSQL pool forwarding (`docker-compose.yml`)**: `DB_MAX_OPEN_CONNS` (default `25`) and `DB_MAX_IDLE_CONNS` (default `10`) are now forwarded from `.env` to `backend`.

### Security
- **Complete Step-Up Re-Authentication & Passwordless SSO Freshness (`backend/`, `frontend/`)**:
  - Extended mandatory step-up re-authentication to `POST /api/auth/2fa/setup`, `POST /api/auth/passkeys/:id/revoke` (plus JSON-body `DELETE /api/auth/passkeys/:id` with no plaintext password headers), and high-privilege admin/crypto-admin control-plane actions (`PUT /api/admin/crypto/pq-recovery/public-key`, `POST /api/admin/crypto/manifest/sync`, `POST /api/admin/crypto/rotate-kek`, `PATCH/DELETE /api/admin/users/:id`, `POST /api/admin/users/:id/delete`, `PATCH /api/admin/settings`).
  - Added first-class step-up support for passwordless OIDC/ForwardAuth auto-provisioned accounts (`has_local_password=false`), accepting a fresh SSO sign-in within the last 10 minutes (+ live TOTP/backup code when 2FA is enabled) so SSO-only users can enroll/revoke Passkeys (including after domain changes), enable 2FA, mint CLI/WebDAV PATs, and perform admin actions without a local password.
- **Strict Pre-Expiry Redis Lease Fencing (`backend/`)**:
  - Enforced strict pre-expiry Redis lease fencing across Burn-After-Read, Janitor, upload completion, and manifest sync to cancel work before lease expiry or upon fencing loss.
- **Unified IPv6 `/64` Rate-Limit Aggregation (`backend/`)**:
  - Applied IPv6 `/64` prefix aggregation consistently across API/auth, WebDAV auth, and OpenGraph crawler rate limiters.
- **Legacy Drop-Box Pipe-Delimited Receipt Verification (`backend/`, `docker-compose*.yml`)**:
  - Added runtime opt-in `DROPBOX_ALLOW_LEGACY_V1_RECEIPTS` (default `false`); when explicitly set to `true`, authenticates both legacy pipe-delimited formats issued before `v2.10.0` (`v2.7.0–v2.9.0` 12-field pipe-delimited `dropbox-receipt-v2:` receipts and pre-`v2.7` `v2.6.0–v2.6.3` 9-field pipe-delimited `dropbox-receipt-v1:` receipts) alongside canonical JSON `dropbox-receipt-v2` verification.

### Changed & Fixed
- **Compose Pool Forwarding & CI/Release Parity (`docker-compose.yml`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`)**:
  - Forwarded `DB_MAX_OPEN_CONNS=25` and `DB_MAX_IDLE_CONNS=10` to `backend` in `docker-compose.yml`.
  - Added cross-platform (`windows/amd64`, `darwin/arm64`, `linux/arm64`) CLI and Management TUI build checks to CI and expanded `release.yml` to 13-point release version synchronization.
- **Documentation, Runbooks & Contributor Workflows**:
  - Synced `DB_MAX_OPEN_CONNS=25`, `DB_MAX_IDLE_CONNS=10`, and `DROPBOX_ALLOW_LEGACY_V1_RECEIPTS=false` across `.env.example`, `backend/.env.example`, `README.md`, and `SECURITY.md`.
  - Documented full `v2.11.0` step-up re-authentication (local password vs. passwordless 10-minute SSO sign-in and admin/crypto-admin routes) in `docs/sso-oidc-passkeys.md`, `SECURITY.md`, `README.md`, `docs/README.md`, and `docs/disaster-recovery.md`.
  - Clarified `/metrics` auth precedence in `SECURITY.md` (when `METRICS_TOKEN` is set, Bearer auth is required even from loopback/RFC1918; when unset, access is restricted to loopback/RFC1918 peer addresses).
  - Updated `CONTRIBUTING.md` to bind standalone local Redis tests on `127.0.0.1:16379:6379` (`TEST_REDIS_ADDR="127.0.0.1:16379"`), wrap interactive `trap ... EXIT` snippet blocks in `( ... )` subshells, expand the Codebase Map to 12 rows (`backend/internal/config/`, `backend/internal/utils/`), and sync CI/PR checklists (`CONTRIBUTING.md`, `.github/PULL_REQUEST_TEMPLATE.md`) with cross-platform builds and 13-point release sync.
  - Added fresh-host volume fallback and creation (`DATA_VOL="${DATA_VOL:-0x40-cloud_0x40_data}"` + `docker volume create`) to the AIO restore procedure in `docs/backup-and-restore.md`.
  - Bumped release/image tags and issue template defaults to `v2.11.0`.

---

## [2.10.0] - 2026-12-14

Step-up re-authentication across Passkeys and PAT creation, IPv6 `/64` rate-limit aggregation & per-account login throttling, Burn-After-Read atomic pre-first-byte burn with Redis lease fencing-loss cancellation, Redis `noeviction` memory protection, canonical JSON `dropbox-receipt-v2` framing, configurable PostgreSQL connection pool bounds, full `v2.10.0` CI parity, and operational docs polish.

> **Upgrading / Breaking Notes**
> - **Step-up re-authentication on Passkeys & PAT creation**: `POST /api/auth/passkeys/register/begin`, `DELETE /api/auth/passkeys/:id`, and `POST /api/auth/tokens` now require current password + live TOTP/backup code (when 2FA is enabled) under `authLimiter` and share the unified `twoFAUserScope` per-user lockout alongside password change and 2FA disable.
> - **Drop-Box legacy pipe-delimited receipt fallback disabled by default**: Active receipts use canonical JSON HMAC framing (`dropbox-receipt-v2`); verification fallback for pre-`v2.10.0` pipe-delimited formats (both `v2.7.0–v2.9.0` 12-field pipe-delimited `dropbox-receipt-v2:` and pre-`v2.7` `v2.6.0–v2.6.3` 9-field pipe-delimited `dropbox-receipt-v1:` receipts) is now opt-in and disabled by default.
> - **Redis `noeviction` policy (`REDIS_MAXMEMORY=256mb`)**: Multi-container Redis 7 runs with `maxmemory-policy noeviction` so live locks, TOTP replay guards, and lockout counters are never evicted under memory pressure.
> - **Runtime `system_settings` precedence**: `/setup` persists `disable_registration` and `default_storage_limit` into `system_settings`; `max_upload_size`, `trash_retention_days`, and `max_versions_per_file` override `.env` once saved in **Admin → Overview & Users → Cloud Settings**.

### Security
- **Step-Up Re-Authentication & Unified `twoFAUserScope` Lockouts (`backend/`)**:
  - Enforced step-up re-authentication (current password + live TOTP or recovery backup code when 2FA is enabled) and `authLimiter` on Passkey registration/deletion (`POST /api/auth/passkeys/register/begin`, `DELETE /api/auth/passkeys/:id`) and PAT creation (`POST /api/auth/tokens`), sharing the unified `twoFAUserScope` per-user lockout with `POST /api/auth/change-password`, `POST /api/auth/2fa/disable`, `POST /api/auth/2fa/verify`, and `POST /api/auth/login/2fa`.
- **IPv6 `/64` Prefix Aggregation & Per-Account Login Throttling (`backend/`)**:
  - Aggregated IPv6 addresses to their `/64` prefix in `RateLimitMiddleware` to prevent host-bit rotation bypasses, and added per-account login throttling (`10` failures / `15m`) on `POST /api/auth/login`.
- **Burn-After-Read Atomic Pre-First-Byte Burn & Lease Fencing Cancellation (`backend/`)**:
  - Upgraded Burn-After-Read shares to atomic pre-first-byte burn with Redis lease fencing-loss stream cancellation and fail-closed `503 Service Unavailable` on Redis outages.
- **Redis `noeviction`, Canonical JSON Receipts & Clamped Upload Limits (`docker-compose.yml`, `backend/`)**:
  - Configured Redis 7 with `maxmemory-policy noeviction` and configurable `REDIS_MAXMEMORY=256mb` to protect live locks, TOTP replay guards, and auth lockouts.
  - Hardened `dropbox-receipt-v2` to canonical JSON HMAC framing with opt-in legacy pipe-delimited verification fallback (covering both `v2.7.0–v2.9.0` 12-field `dropbox-receipt-v2:` and pre-`v2.7` `v2.6.0–v2.6.3` 9-field `dropbox-receipt-v1:` receipts) disabled by default, clamped `MAX_UPLOAD_SIZE <= 0` back to the default `5 GiB`, and added upgrade-safe legacy duplicate path deduplication.

### Changed & Fixed
- **Database Pool Configuration & CI Parity (`.env.example`, `.github/workflows/ci.yml`)**:
  - Exposed configurable PostgreSQL connection pool bounds (`DB_MAX_OPEN_CONNS=25`, `DB_MAX_IDLE_CONNS=10`) alongside `REDIS_MAXMEMORY=256mb`.
  - Expanded CI parity across both crypto fuzz targets (`FuzzDecryptStreamHeader` and `FuzzDecryptZstdBounded`, `-fuzztime=2s`), live PostgreSQL 16 service integration (`TestPostgresServiceIntegration` real `REPEATABLE READ` `AuditService.VerifyChain`) + live Redis 7 Burn-After-Read lease tests, full production `docker-compose.yml` stack E2E smoke testing, frontend CSP/security-header verification, and extracted `/usr/local/bin/0x40-cloud` wrapper `shellcheck`.
- **Documentation, Runbooks & Governance Polish**:
  - Updated `CONTRIBUTING.md` and `.github/PULL_REQUEST_TEMPLATE.md` with a 10-row **Codebase Map**, runnable commands for both crypto fuzz targets and local PostgreSQL/Redis integration tests against `docker-compose.dev.yml`, and full `v2.10.0` CI pipeline parity.
  - Clarified the audit-chain suffix truncation (`K+1..N`) caveat and documented all `v2.10.0` security controls in `SECURITY.md`.
  - Standardized exact **Admin → Overview & Users → Cloud Settings** UI paths and `/setup` vs. Admin precedence across `README.md`, `.env.example`, `backend/.env.example`, and `CHANGELOG.md`.
  - Updated `docs/backup-and-restore.md` helper containers to `alpine:3.24`, added `chown "${PUID:-1000}:${PGID:-1000}" ./backups` to prevent `su-exec` `EACCES`, and standardized `${PUID:-1000}:${PGID:-1000}` on restores.
  - Added **Resource Footprint (AIO vs. Multi-Container)** and **Troubleshooting FAQ** sections to `docs/README.md` (linked from `README.md`), updated `docs/sso-oidc-passkeys.md` for Passkey step-up re-auth, and bumped release tags/templates to `v2.10.0`.

---

## [2.9.0] - 2026-12-14

Burn-After-Read first-byte destruction & fail-closed Redis burn leases, unified 2FA/password-change rate limiting & lockouts, path-scoped OIDC/Passkey ceremony cookies, Drop-Box receipt HKDF separation (`dropbox-receipt-v2`), explicit `> 100 MiB` PQ Drop-Box consent gate, `multipart-*` temp-file sweeping, expanded `v2.9.0` CI verification, and operational runbook parity.

> **Upgrading / Breaking Notes**
> - **Burn-After-Read fail-closed semantics**: Burn-After-Read shares now burn once authenticated payload bytes are written to the client (closing mid-stream TCP-reset bypasses while preserving shares if storage/decryption fails before the first byte) and fail closed with `503 Service Unavailable` on Redis burn-lease outages.
> - **Runtime `system_settings` precedence**: `/setup` persists `disable_registration` and `default_storage_limit` into `system_settings`; `max_upload_size`, `trash_retention_days`, and `max_versions_per_file` override `.env` once saved in **Admin → Overview & Users → Cloud Settings**.
> - **Upgrading from `v2.6.x`?** Also review the `v2.8.0` and `v2.7.0` upgrading notes below (fail-closed registration/OIDC defaults, two-tier Compose networks, mandatory 2FA step-up on password change, and CLI guardrails).

### Security
- **Burn-After-Read First-Byte Destruction & Fail-Closed Leases (`backend/`)**:
  - Triggered burn-after-read share destruction once authenticated payload bytes are written to the client — preventing mid-stream TCP-reset replays while preserving shares if upstream storage or decryption errors occur before the first byte.
  - Failed closed (`503 Service Unavailable`) on Redis burn-lease outages so concurrent or race-window requests cannot bypass one-time consumption.
- **Unified 2FA & Password-Change Rate Limiting / Lockouts (`backend/`)**:
  - Enforced `authLimiter` (15 req/min) and unified per-user 2FA/password-change failure lockouts across `POST /api/auth/2fa/verify`, `POST /api/auth/2fa/disable`, and `POST /api/auth/change-password`.
- **Path-Scoped OIDC & Passkey Ceremony Cookies (`backend/`)**:
  - Restricted `oidc_state` cookies strictly to `/api/auth/oidc` and `passkey_reg_ceremony` / `passkey_login_ceremony` cookies strictly to `/api/auth/passkeys` instead of site-wide `Path=/`.
- **Drop-Box Receipt HKDF Key Separation (`backend/internal/crypto/hkdf.go`, `services/`)**:
  - Formalized `PurposeDropBoxReceipt` (`dropbox-receipt-v2`, derived from `ENCRYPTION_KEY`) with historical receipt-key retention across O(1) `ENCRYPTION_KEY` rotations alongside `pat-pepper`, `backup-pepper`, and `audit-chain-v1`; retained `dropbox-receipt-v1` (under `JWT_SECRET`) strictly as a legacy verification fallback for pre-`v2.8` receipts.
- **Explicit `> 100 MiB` PQ Drop-Box Consent Gate (`frontend/`)**:
  - Ensured browser uploads to offline-key PQ Drop-Boxes larger than `100 MiB` never silently fall back to server-side PQ encapsulation — senders must explicitly confirm before transmitting plaintext over TLS for server-side encapsulation.
- **Orphaned Multipart Temp-File Sweeping (`backend/`)**:
  - Added startup and periodic Janitor sweeps for orphaned `multipart-*` spill files inside `TEMP_UPLOAD_DIR`.

### Changed & Fixed
- **Expanded `v2.9.0` CI Gates (`.github/workflows/ci.yml`)**:
  - Verified live PostgreSQL 16 + live Redis 7 (`TEST_REDIS_ADDR`) integration tests, 2-second Go fuzz smoke checks, Phase-1 `root` → `su-exec` privilege-drop smoke tests for `aio` and `backend`, live frontend HTTP + `.mjs` immutable cache smoke testing, management DooD Compose verification, and Trivy container image CVE scans.
- **Documentation, Runbooks & `.env.example` Parity**:
  - Removed inaccurate claims telling users to use the `0x40` CLI for `> 100 MiB` client-side E2EE uploads in `README.md` and `SECURITY.md`, clarifying browser WASM `100 MiB` scope, explicit PQ Drop-Box confirmation, and actual `0x40` CLI capabilities (`keygen`, `get --pq-key`, `decrypt`, `rescue`, plus server-encrypted streaming `put`/`sync`/`bisync`).
  - Synced `SECURITY.md` and `docs/disaster-recovery.md` with `dropbox-receipt-v2` / `dropbox-receipt-v1` HKDF separation, adaptive Zstd bounds (`[1 KiB, 32 MiB]`, 4-slot concurrency cap), Burn-After-Read, unified auth lockouts, cookie path scoping, and `multipart-*` sweeping.
  - Updated `docs/backup-and-restore.md` so the Alpine AIO online SQLite backup runs `sqlite3` as `${PUID:-1000}:${PGID:-1000}` via `su-exec` with `umask 077` and in-container `PRAGMA integrity_check;` (eliminating `root:root 0600` files and WAL ownership lockouts), and moved `chmod 700 ./backend/storage` after `rsync -a` in Multi-Container restores.
  - Updated `docs/reverse-proxy.md` to block both `/metrics` and `/metrics/*` across Caddy, Nginx, and Traefik v3.
  - Separated Multi-Container vs. AIO defaults and documented DB `system_settings` precedence in `.env.example` (plus `backend/.env.example` and `README.md`), removed the fork-template contact placeholder from `CODE_OF_CONDUCT.md`, synced `CONTRIBUTING.md` and `.github/PULL_REQUEST_TEMPLATE.md` with `v2.9.0` CI, and bumped default release tags/templates to `v2.9.0`.

---

## [2.8.0] - 2026-12-14

Bundled Vite module Web Worker for `0x40-crypto.wasm`, mandatory 2FA step-up on password changes, expanded OIDC JWKS & PKCE public-client support, transactional `REPEATABLE READ` audit chain verification, path-scoped share/Drop-Box unlock cookies, `TMPDIR` upload routing, expanded `PUID`/`PGID` bounds, and operational documentation & CI hardening.

> **Upgrading / Breaking Notes**
> - **Fail-closed defaults (from `v2.7.0+`)**: `DISABLE_REGISTRATION=true` and `OIDC_AUTO_LINK_BY_EMAIL=false` are now the defaults. Operators upgrading from `v2.6.x` who rely on open self-registration or email-based OIDC account linking must set them explicitly in `.env`.
> - **Two-tier Docker Compose networks**: `docker-compose.yml` uses `0x40-edge` and `internal: true` `0x40-internal` instead of the legacy single `0x40-network`. Update any custom Compose override files that attach to `0x40-network`.
> - **Mandatory 2FA step-up on password change**: `POST /api/auth/change-password` now requires a valid TOTP or recovery backup code whenever TOTP 2FA is enabled on the account.
> - **CLI exit & overwrite guardrails**: `0x40 rescue --verify-only` now exits non-zero if any manifest object is missing or fails AEAD/SHA-256 verification, and `0x40 keygen --out <file>` refuses to overwrite an existing recovery kit unless `--force` is passed.

### Security
- **Bundled Vite Module Worker & Fail-Closed WASM Builds (`frontend/vite-project/`)**:
  - Replaced the separate unverified `public/wasm-worker.js` script with a content-hashed Vite module Web Worker bundling Go's `wasm_exec.js` directly into the worker chunk, eliminating runtime `importScripts` TOCTOU.
  - Made production Vite builds fail closed if required WASM artifacts are absent, while retaining atomic single-fetch SHA-384 SRI verification of `0x40-crypto.wasm` before `WebAssembly.instantiate`.
- **Mandatory 2FA Step-Up & Scoped Unlock Cookies (`backend/`)**:
  - Enforced 2FA step-up verification (TOTP or backup code) on `POST /api/auth/change-password` whenever TOTP is enabled on the user account.
  - Restricted public share (`share_access_<token>`) and Drop-Box (`dropbox_access_<token>`) unlock cookies to their respective public API paths rather than site-wide `Path=/`.
- **Transactional Audit Verification & Empty-Table Tamper Detection (`backend/`)**:
  - Executed `AuditService.VerifyChain()` (`GET /api/admin/audit/verify`) inside a `REPEATABLE READ` read-only transaction to eliminate concurrent-append read skew across batches, and returned a tamper failure (`valid: false`) if `audit_logs` is empty on an already-initialized instance.
- **Expanded OIDC JWKS & PKCE Public Client Support (`backend/`)**:
  - Added `RS384`, `RS512`, `ES384`, and `ES512` alongside `RS256` and `ES256` for JWKS ID-token verification, validated `azp` whenever present, and made `OIDC_CLIENT_SECRET` optional for PKCE public clients (`S256` remains mandatory).
- **Container Runtime & CI Hardening**:
  - Routed `TMPDIR` into `TEMP_UPLOAD_DIR` in `backend/entrypoint.sh` and `backend/entrypoint-aio.sh` so temporary files stay off the bounded `64 MiB` `/tmp` `tmpfs`, and expanded canonical non-zero `PUID`/`PGID` validation to `[1, 2147483647]`.
  - Tightened `.github/workflows/ci.yml` with `npm audit --audit-level=moderate` across all dependencies, byte-for-byte `cmp -s` verification of `wasm_exec.js` alongside `0x40-crypto.wasm`, `shellcheck -S warning` on shell scripts, PostgreSQL 16 + Redis 7 integration tests, hardened container smoke tests, and Trivy image CVE scanning.

### Added
- **Documentation Index (`docs/README.md`)**: Added a central index linking all operational runbooks, governance documents, and a `0x40` CLI quick reference.
- **AIO Master Key Rotation Env Forwarding (`docker-compose.aio.yml`)**: Forwarded `${ENCRYPTION_KEY:-}` and `${ENCRYPTION_KEY_PREVIOUS:-}` from host `.env` into AIO containers for zero-downtime key rotation.
- **CLI Safety Flags (`cli/`)**: Added `--force` overwrite protection to `0x40 keygen --out` and strict non-zero exit handling on `0x40 rescue --verify-only` failures.

### Changed & Fixed
- **Security Spec & Runbook Accuracy**:
  - Corrected the Hybrid KEM combiner transcript formula in `SECURITY.md` to match `backend/internal/crypto/pqkem.go` verbatim (`salt = SHA-256("0x40-hybrid-kem-v1:" || contextLabel || ephX25519Pub || recipientX25519Pub || mlkemCiphertext)`).
  - Decoupled Traefik v3 Option A (Docker Labels) from the optional dynamic file provider transport (`ox40-long`) in `docs/reverse-proxy.md` so Option A works standalone copy-paste.
  - Updated `docs/disaster-recovery.md` with separate Multi-Container and AIO `ENCRYPTION_KEY` rotation steps (documenting `entrypoint-aio.sh`'s non-overwriting `/data/.0x40-secrets.env` behavior) and exact Admin UI labels (**Sync Manifest**, **Rotate File KEK**).
  - Fixed `docs/backup-and-restore.md` to enforce `umask 077` / `chmod 600` on SQLite online backups, remove ambiguous multi-snapshot globs, and preserve secret separation during AIO restores.
  - Updated `README.md` (`--token-stdin` login example, tag-pinned `v2.8.0` URLs, `install.sh --offline` note, upgrade callout), `docs/sso-oidc-passkeys.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (removed Security Advisories routing for CoC reports), `.env.example` (added `PORT=8080`, bumped `IMAGE_TAG=v2.8.0`), `backend/.env.example`, and `.github/` templates.

---

## [2.7.0] - 2026-12-14

Atomic WebAssembly binary SHA-384 SRI verification, fail-closed registration and OIDC email-linking defaults, internal Docker network isolation, SLSA container image provenance, operational runbooks, and documentation accuracy overhaul.

### Security
- **Build-Time SHA-384 SRI for `0x40-crypto.wasm` & `wasm_exec.js`**: Extended Vite build-time SRI digest generation to cover both `wasm_exec.js` and `0x40-crypto.wasm`; the crypto Web Worker fetches the WASM binary once, verifies its SHA-384 digest atomically over the exact `ArrayBuffer` passed to `WebAssembly.instantiate` (eliminating TOCTOU), and fails closed over HTTPS if `crypto.subtle` is unavailable.
- **Fail-Closed Auth & Registration Defaults**: Changed `DISABLE_REGISTRATION` to default to `true` across backend config, Docker Compose, AIO, and `.env.example` (First-Run Setup Wizard `/setup` remains unaffected), and added `OIDC_AUTO_LINK_BY_EMAIL` defaulting to `false` so OIDC logins never implicitly bind to pre-existing local accounts by email unless explicitly opted in.
- **Container Network Isolation & SLSA Image Attestations**: Split multi-container networking in `docker-compose.yml` into `0x40-edge` (`caddy`, `frontend`, `backend`) and an `internal: true` `0x40-internal` bridge (`postgres`, `redis`, `backend`) with `cap_drop: [ALL]` and log rotation across services, and extended signed SLSA Build Provenance attestations (`actions/attest-build-provenance`) in `release.yml` to cover multi-arch GHCR container images alongside release binaries.

### Added
- **Operational Runbooks (`docs/`)**:
  - `docs/backup-and-restore.md` — secret separation, safe online SQLite WAL backups (`sqlite3 .backup`), PostgreSQL `pg_dump`, local/S3 storage backups, and restore verification checklist.
  - `docs/reverse-proxy.md` — running single-container AIO behind external Caddy, Nginx, or Traefik with streaming uploads/WebDAV, forwarded headers, and `/metrics` lockdown.
  - `docs/sso-oidc-passkeys.md` — concrete OIDC configurations for Pocket ID, Authentik, Authelia, and Keycloak, fail-closed `/32` ForwardAuth setup, and WebAuthn Passkeys (`UV=1`).
  - `docs/disaster-recovery.md` — end-to-end offline PQ recovery (`0x40 keygen` → `_0x40/manifest.enc` → `0x40 rescue --s3`), zero-downtime O(1) `ENCRYPTION_KEY` rotation, and `0x40-migrate` `Local ↔ S3` ciphertext migration.

### Changed
- **Documentation & Repository Hygiene**:
  - Aligned `SECURITY.md` with exact code behavior across HKDF domain-separation tables (`ENCRYPTION_KEY` vs. `JWT_SECRET` subkeys plus hybrid KEM combiner `0x40-x25519-mlkem768-v1`), `FlagCompressed` WASM fail-closed rejection, `100 MiB` browser WASM cap and PQ Drop-Box server-side fallback, streaming AEAD unverified-tail release trade-off, reverse-proxy TLS PQC scope, and audit log HMAC threat boundary.
  - Updated `README.md` with one-command AIO quickstart, corrected manual storage `chmod`/`chown` ordering, **Scope & Trade-offs**, updated architecture diagram (`@og_crawler` + AIO note), and runbook links.
  - Synchronized `.env.example`, `backend/.env.example`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, and `.github/` issue/PR templates for `v2.7.0`; removed unused Vite boilerplate (`frontend/vite-project/README.md`, `react.svg`) and unlinked legacy screenshots.

---

## [2.6.3] - 2026-12-14

Supply-chain pinning, SLSA build provenance, runtime container hardening, Web Worker WASM offloading with SHA-384 SRI, and multi-container OpenGraph crawler routing.

### Security
- **CI/CD Supply-Chain Pinning, WASM Verification & SLSA Provenance**:
  - Pinned every GitHub Action `uses:` reference across `.github/workflows/ci.yml`, `docker-publish.yml`, and `release.yml` to verified 40-character commit SHAs while keeping `persist-credentials: false`.
  - Locked CI and release Go toolchains to exact `1.26.12` (`check-latest: false`) and added a byte-for-byte `cmp -s` verification step confirming that committed `frontend/vite-project/public/0x40-crypto.wasm` matches the reproducible `-trimpath -buildvcs=false -ldflags="-w -s -buildid="` build.
  - Added signed SLSA build provenance attestations (`actions/attest-build-provenance`, `id-token: write`, `attestations: write`) for all cross-compiled `dist/0x40-*` release binaries and `dist/SHA256SUMS.txt`.
- **Pinned Multi-Arch Container Digests & Runtime Hardening**:
  - Pinned all `FROM` base images in `Dockerfile.aio`, `backend/Dockerfile`, `frontend/vite-project/Dockerfile`, and `management/Dockerfile`, plus `postgres:16-alpine`, `redis:7-alpine`, and `caddy:2.9-alpine` in `docker-compose.yml`, to verified multi-arch OCI index `@sha256:` digests.
  - Enforced `read_only: true` root filesystems, bounded `tmpfs` mounts, `pids_limit` caps, and configurable `mem_limit` defaults (`POSTGRES_MEM_LIMIT`, `REDIS_MEM_LIMIT`, `BACKEND_MEM_LIMIT`, `FRONTEND_MEM_LIMIT`, `CADDY_MEM_LIMIT`, `AIO_MEM_LIMIT`) across every service in `docker-compose.yml` and `docker-compose.aio.yml`.
- **Browser WASM Worker Isolation & Build-Time SHA-384 SRI**:
  - Offloaded `0x40-crypto.wasm` execution into a dedicated Web Worker to keep cryptographic operations off the UI thread and verified build-time SHA-384 Subresource Integrity digests before WASM instantiation.
- **Multi-Container OpenGraph Routing & Crypto Hygiene**:
  - Added an `@og_crawler` matcher in `Caddyfile` routing recognized social link-preview crawlers on `/share/*` and `/drop/*` to `backend:8080` before the static frontend fallback so OpenGraph cards render across multi-container deployments without exposing locked share metadata.
  - Removed unused `PurposeManifest` label from `backend/internal/crypto/hkdf.go`, bumped default `IMAGE_TAG` to `v2.6.3`, and aligned `SECURITY.md`, `.env.example`, `install.sh`, and `README.md`.

---

## [2.6.2] - 2026-12-14

Security hardening release addressing high-, medium-, and low-severity audit findings across backend, frontend, CLI, Management TUI, containers, installer, and CI/CD.

### Security
- **Eliminated Same-Origin `blob:` Preview XSS & Shell Injection**:
  - Replaced MIME blacklist fallback in `DetectSafeMimeType` with a strict passive MIME allowlist neutralizing XML/SVG/HTML types even on `*.pdf.0x40enc` and XML-bodied `.pdf` uploads; stripped shell metacharacters from Drop-Box filenames.
  - Required `%PDF-` magic bytes, forced `application/pdf`, and sandboxed PDF iframes in `PQDecryptModal.tsx` and `DownloadPage.tsx`; migrated non-E2EE PDF previews in `filePreview.tsx` to `fetch`+`Blob` so `X-Frame-Options: DENY` and `frame-ancestors 'none'` remain intact; replaced the DOCX sanitizer with lazy-loaded `DOMPurify` + CSS breakout stripping + ZIP uncompressed size caps; hardened Markdown link/image rendering.
  - Added POSIX single-quote escaping (`posixShellQuote`) across all copyable CLI snippets in `PQDecryptModal.tsx`, `FileInspector.tsx`, `Settings.tsx`, and `cli/commands.go`.
  - Added full SPA CSP, `X-Frame-Options: DENY`, and `Permissions-Policy` to every `location` block of standalone `frontend/vite-project/nginx.conf`, and aligned `security_headers.go` (`payment=(), usb=()`).
- **Atomic OIDC Schema, Passkey/MFA, ForwardAuth & User Deletion Fixes**:
  - Added explicit `gorm:"column:oidc_issuer"` / `gorm:"column:oidc_subject"` tags with idempotent startup rename migration from legacy `o_id_c_issuer` / `o_id_c_subject` columns, atomically shipped with blocking OIDC email auto-linking onto Passkey-only / TOTP / admin accounts and checking `IsActive` before mutation, plus switching `OIDC_AUTO_REGISTER` default to `false`.
  - Made `AdminService.DeleteUser` delete `PasskeyCredential`, files, versions, shares, tokens, sessions, and `User` in one atomic DB transaction before post-commit storage deletion, and added transactional last-admin guards + persistent `setup_completed` lock.
  - Fixed login password >1024-byte timing side-channel, added context-aware Argon2id semaphore, atomic CAS 2FA backup-code consumption + Redis Lua lockouts, deterministic HMAC dummy Passkey IDs + post-crypto `IsActive` check + current-ceremony `HasUserVerified()` + mandatory ceremony cookie, ForwardAuth `0.0.0.0/0` / admin email-fallback blocks, `Referer` CSRF fallback, and `authLimiter` on `/logout` & `/change-password`.
- **Audit Chain Durability, Encrypted Notification Secrets & SSRF Expansion**:
  - Persisted historical `audit-chain-v1` keys across `ENCRYPTION_KEY` rotations, added `pg_advisory_xact_lock` on Postgres `AppendChained`, switched `VerifyChain()` to lock-free 1,000-row streaming batches, wired audit hooks across Share/DropBox/PQ/Janitor/Notification settings with real actor IP, and removed the legacy server-side `POST /api/admin/crypto/pq-recovery/generate` route.
  - Encrypted `notify_webhook_secret` and `notify_telegram_bot_token` at rest in `system_settings` via `HKDF("settings-secret-v1")` AES-256-GCM with rotation support; expanded SSRF blocklist (NAT64, 6to4, Teredo, `198.18.0.0/15`, `240.0.0.0/4`, doc ranges) and reused a single SSRF-safe `*http.Client`.
- **Container Root-LPE Elimination, Entrypoints, `install.sh` & AIO Perimeter**:
  - Kept `/app`, binaries, and entrypoint scripts owned by `root:root` (`0755`/`0555`) in `Dockerfile.aio` and `backend/Dockerfile`, restricting `chown appuser` strictly to writable data paths.
  - Hardened `entrypoint.sh` & `entrypoint-aio.sh`: canonical non-zero `PUID`/`PGID` validation (rejecting `0`, `00`, leading zeros; upper bound expanded to `2147483647` in `v2.8.0`), symlink checks (`[ ! -L ]` + `chown -Rh`), fail-closed Phase 2 `id -u`/`id -g != 0` check, `umask 077` + `chmod 600` on SQLite files, and separate secret tracking so external `ENCRYPTION_KEY` is never written to `/data/.0x40-secrets.env`.
  - Bound `docker-compose.aio.yml` to `127.0.0.1:8080` by default, introduced dedicated `GIN_TRUSTED_PROXIES` (loopback default, Caddy bridge in `docker-compose.yml`), moved Redis password out of `--requirepass` argv into `0600` config, removed `build:` from AIO Compose, and added `no-new-privileges` / `cap_drop` / frontend `HEALTHCHECK` / root & `management/` `.dockerignore`.
  - Hardened `install.sh` with `printf '%q'` wrapper escaping, strict `DOMAIN` / `api.ipify.org` validation, atomic `mktemp` `0600` `.env` writes, removal of secret prefix logging, and `PUID:PGID`-aware `chown -Rh`.
- **Storage, Upload, WebDAV, CoW Versioning, Drop-Box/ZK & Folder Share Safety**:
  - Wrapped `POST /api/files/upload` and all 27 JSON endpoints in `http.MaxBytesReader`, added per-user quota reservations & concurrent session caps (16/user), bounded WebDAV XML (`256 KiB`), `LOCK` decorator (256/user, 4 KiB owner, max 1h TTL), `Depth: infinity` `403`, per-user WebDAV rate limiter, and fail-closed bounded auth limiter.
  - Bounded adaptive Zstd buffering to 4 non-blocking slots with O(1) streaming fallback + `clear()`; replaced `ThumbnailService` worker count with a `256 MiB` byte-weighted semaphore accounting for `ColorModel` + `ApproxBiLinear` >16 MP.
  - Made Drop-Box `upload_token` strictly single-use, added partial `UNIQUE` index on `shared_files(zk_object_key)`, required `Flags == 0 && ExtHeaderLen == 0` on ZK shares, and billed `MAX(size, encrypted_size)` across quotas.
  - Serialized `DeleteFileVersion`, `DeleteFilePermanently`, and non-versioned text updates under `lockFileVersion` with transactional `RowsAffected == 1`; revoked matching folder shares on `DeleteFolder` / `BatchAction("delete")` / `EmptyTrash`; disabled `/preview` when download limits are set; withheld locked share/Drop-Box metadata before unlock; purged expired ZK shares in Janitor; fixed glibc PostgreSQL `COLLATE "C"` folder prefix queries & `drop_boxes.folder_path` updates; upgraded `0x40-migrate` to SHA-256 verification and two-pass `--delete-source`, and migrated `LocalBackend` to `os.OpenRoot`.
- **Go CLI (`0x40` v2.6.2) & Management TUI**:
  - Ported `minChunkSize = 4096` and Zstd decompression bomb limits (`64 MiB` window, 100×/4 GiB cap) into `cli/stream_decrypt.go`.
  - Fixed `sync`/`bisync` symlink `localDir` (`EvalSymlinks`), `ServerURL` state binding, `os.OpenRoot` confinement, `.0x40ignore` sync exclusion, kernel `flock`/`LockFileEx` locking, strict `CheckRedirect` preventing Bearer PAT leaks, atomic `0600` `cmdGet`, `0600`/`0700` umask-safe output permissions, response/read caps, `--password-stdin` + TTY echo masking, and ANSI output sanitization.
  - Replaced `godotenv.Overload` in Management TUI with a Compose-accurate local `.env` parser + minimal `cleanComposeEnv()`, blocked double `ENCRYPTION_KEY` rotation while `ENCRYPTION_KEY_PREVIOUS` is set (atomic dual-key rewrite + `0600` `.env.bak`), validated `DOMAIN`/IP, checked all `updateEnv` errors, and fully redacted `maskSecret`.
- **Toolchain, Supply Chain & Frontend Hygiene**:
  - Upgraded `backend/go.mod`, `cli/go.mod`, and `management/go.mod` to **`go 1.26.12`** (closing 46 Go `1.26.0` stdlib advisories in binary builds), rebuilt `0x40-crypto.wasm` reproducibly with `-buildvcs=false -buildid=`, updated `minimatch` devDeps (`npm audit` = 0 vulnerabilities across prod + dev), added `persist-credentials: false` across workflows, pinned `govulncheck@v1.11.0`, added `.github/dependabot.yml`, cleared `#key=` & `AuthContext` on 401, validated `og:url` against `ALLOWED_ORIGINS`, and synced `.env.example`, `SECURITY.md`, and `CONTRIBUTING.md`.

---

## [2.6.1] - 2026-12-14

Security, reliability, performance, supply-chain, CI/CD, CLI, Management TUI, and documentation hardening release addressing independent audit findings across backend, frontend, and operations.

### Security
- **Zero-Knowledge Share Hardening & Janitor Safety (`backend/internal/repositories`, `services`, `handlers`)**:
  - Included active ZK share blobs (`shared_files.zk_object_key`) in `ListAllReferencedKeys()` so the background Janitor never garbage-collects active `#key=` shares, and accounted `zk_size` in per-user storage quotas.
  - Scoped ZK object keys strictly to `users/<uid>/zk/<uuid>.enc`, added `http.MaxBytesReader` (`128 MiB + 2 MiB`) before multipart parsing, rejected `FlagCompressed` / non-standard chunk sizes on pre-encrypted uploads, and billed quotas on `max(plaintextSize, ciphertextSize)`.
  - Upgraded share and Drop-Box unlock cookies to `HKDF-SHA256` domain-separated subkeys (`share-access-v1` / `dropbox-access-v1`) with embedded 24h expiry.
- **Auth, Passkeys, OIDC, ForwardAuth, CSRF & Audit Log (`backend/internal/services`, `middleware`, `cmd/server`)**:
  - Enforced WebAuthn `UserVerification=required` (`UV=1`), eliminated email account enumeration in `BeginLogin`, validated dynamic `Origin` against `ALLOWED_ORIGINS`, and checked ceremony cookies in finish flows.
  - Blocked OIDC email auto-linking onto TOTP-enabled local accounts, enforced RSA modulus `>= 2048` bits in JWKS verification, required non-empty `ui.Sub == claims.Subject`, separated `TRUSTED_PROXY_AUTO_REGISTER` from `OIDC_AUTO_REGISTER`, rejected duplicate ForwardAuth headers, and removed CSRF-exempt `GET /api/auth/forward-login`.
  - Added per-user 2FA lockout across distinct challenges (5 failures / 15m) plus rate limiting on `Verify2FA`, restricted Bearer CSRF bypass strictly to `0x40_pat_*` tokens, and made `RateLimitMiddleware` fall back fail-closed to a bounded 50k-entry in-memory limiter on Redis errors.
  - Upgraded the audit log chain to transactional `AppendChained` canonical-JSON `HMAC-SHA256` covering `ID`, `ActorUsername`, and `IPAddress`, and wired audit recorders across auth, 2FA, tokens, admin management, and KEK rotation.
- **Crypto & Thumbnail Bomb Guards (`backend/internal/crypto`, `services/thumbnail_service.go`)**:
  - Enforced `minChunkSize = 4096`, guarded `DecryptChunkRange` against `FlagCompressed`, and capped Zstd stream decompression to prevent decompression bombs.
  - Raised thumbnail header peek budget to `1 MiB`, failed closed on `image.DecodeConfig` errors, and downscaled to `<= 480px` before EXIF orientation rotation to prevent multi-hundred-MB heap spikes.
- **Eliminated Root Secret Sourcing in AIO (`Dockerfile.aio`, `backend/entrypoint-aio.sh`)**: Removed static `USER appuser` so `entrypoint-aio.sh` initializes `/data` ownership for non-zero `PUID`/`PGID` and immediately drops root via `su-exec` *before* parsing `/data/.0x40-secrets.env` strictly as validated key-value data (`grep`/`cut`, zero shell `.`/`source` execution).
- **Hardened SPA Content-Security-Policy (`Caddyfile`, `backend/internal/spa/spa.go`, `frontend/`)**: Extracted the theme bootstrap script into `public/theme-init.js`, removed `'unsafe-inline'` and `blob:` from `script-src`, sandboxed DOCX previews inside `<iframe sandbox="" srcDoc={...} />`, tightened `object-src` and `frame-ancestors` to `'none'`, and kept `/metrics` internal-only by default in `Caddyfile`.
- **Management TUI Dependency Upgrade (`management/`)**: Upgraded `management/go.mod` from Go 1.21 (`golang.org/x/net v0.17.0`) to Go `1.26.0` with patched dependencies (`0` `govulncheck` vulnerabilities), made `.env` updates atomic (`0600` temp file + `Sync` + `os.Rename`) with `$` → `$$` Compose escaping, and preserved `ENCRYPTION_KEY_PREVIOUS` during key rotation for zero-downtime O(1) KEK re-wrap.

### Fixed
- **Backend Storage, Versioning, Prometheus & Database Reliability (`backend/`)**:
  - Renamed all Prometheus metrics from invalid `0x40_*` identifiers to grammar-compliant `ox40_*` names (`^[a-zA-Z_:][a-zA-Z0-9_:]*$`), whitelisted HTTP/WebDAV method labels, and cached `DBStats` for 30s.
  - Serialized CoW version overwrites and restores with per-file locks + DB transactions + `uniqueIndex(file_id, version_number)`, pruning old blobs only post-commit.
  - Pre-opened storage streams before sending `200`/`206` headers in `DownloadFile` and `DownloadVersion` so missing objects return clean `404`/`500` JSON instead of truncated streams.
  - Skipped `IsE2EE` files gracefully in ZIP exports and switched already-compressed extensions to `zip.Store`; replaced `LIKE` folder-subtree queries with exact case-sensitive B-tree range bounds and batched `IN` queries in chunks of 500 IDs.
  - Tuned PostgreSQL connection pool (`MaxOpenConns=25`, `MaxIdleConns=10`, `ConnMaxLifetime=30m`), wired `CACHE_DRIVER` parsing, added clean SQL DB close on shutdown, and added stale WebDAV temp-file cleanup (`dav-upload-*`) to the Janitor.
- **Frontend Bundle Splitting, WASM Caching, Mobile/A11y & Tests (`frontend/vite-project/`)**:
  - Reduced initial JS payload by **87%** (from 2.48 MB monolith to 93.8 kB entry + 232.5 kB `react-vendor`, ~108 kB gzip) via `React.lazy` page splitting, `ErrorBoundary`, and dynamic `import()` for `heic2any`, `docx-preview`, and `read-excel-file`.
  - Served `/0x40-crypto.wasm`, `/wasm_exec.js`, and `/theme-init.js` with `Cache-Control: public, max-age=0, must-revalidate` in both Nginx and embedded SPA server; fixed `wasmCrypto.ts` retry cleanup on script load error and capped browser PQ decryption at 100 MiB.
  - Deduplicated `/api/auth/me` via shared `AuthContext`, fixed mobile overlay z-index collisions, hardened `ConfirmModal` (Cancel focus & Enter disabled on destructive dialogs, focus trap), added `aria-live` toasts and `aria-sort` column headers, achieved zero ESLint errors/warnings (`--max-warnings 0`), removed dead assets, and added Vitest unit tests (24 passing tests).
- **CI/CD & Container Supply Chain (`.github/workflows/*`, `frontend/vite-project/Dockerfile`)**:
  - Added multi-arch (`linux/amd64`, `linux/arm64`) **All-in-One (`ghcr.io/dreamer0iq/0x40-cloud/aio`)** image publishing to `release.yml` and `docker-publish.yml`.
  - Updated `frontend/vite-project/Dockerfile` to compile `0x40-crypto.wasm` and copy `wasm_exec.js` directly from `backend/cmd/wasm-crypto` source during container builds.
  - Cross-compiled `0x40-migrate` binaries in `release.yml`, added `cli/go.sum` to `setup-go` cache paths, and added `entrypoint-aio.sh` and `docker-compose.aio.yml` checks to `release.yml`.
  - Expanded `ci.yml` with `-tags embedspa` & `GOOS=js GOARCH=wasm` builds, `govulncheck ./...` on `cli/` and `management/`, and `npx eslint .` + `npm test` on `frontend/`.
- **Production Compose, `.env.example` & Installer**:
  - Removed `build:` directives from production `docker-compose.yml` (moved local source build overrides into `docker-compose.dev.yml`) so `IMAGE_TAG` pinning is honored by default.
  - Forwarded all v2.5/v2.6 environment variables (`OIDC_*`, `TRUSTED_PROXY_*`, `WEBAUTHN_*`, `METRICS_TOKEN`, `PUID`, `PGID`) in `docker-compose.yml` and documented them in `.env.example`.
  - Fixed `install.sh` to use strictly lowercase `ghcr.io/dreamer0iq/...`, escape `$` as `$$` when writing `.env`, and include `IMAGE_TAG`, `PUID`/`PGID`, and retention/version defaults.
- **CLI Hardening (`cli/` `v2.6.1`)**:
  - **`0x40 put -` O(1) Memory Streaming**: Replaced unbounded in-RAM chunk buffering with a `5 MiB + 1 byte` probe and private `0600` temp-file spooling via a 32 KiB buffer for streams >5 MiB while preserving pre-upload SHA-256 deduplication and zero-disk direct upload for streams ≤5 MiB.
  - **`0x40 bisync` Safety & Reliability**: Added `RemoteDir` mismatch safety abort (with explicit `--reset-state` opt-in), skipped `IsE2EE` remote files to prevent infinite re-download loops, bounded `makeConflictRelPath` with immediate non-`ErrNotExist` error propagation, added exclusive `.0x40-bisync.lock` concurrency locking with stale-PID cleanup, and added `(size, mtime)` TOCTOU checks before local deletion or overwrite.
  - **`0x40 rescue --s3`**: Switched to direct `GetObject` manifest and object fetching (0 `ListObjectsV2` calls, O(1) memory, works with least-privilege `s3:GetObject`-only IAM policies), disabled automatic HTTP redirects (`http.ErrUseLastResponse`) to surface clear S3 region/endpoint diagnostics on `301`/`307`, added `SIGINT`/`SIGTERM` temp-file cleanup, and added `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_REGION` env var fallbacks.
- **Documentation (`SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`)**: Aligned security policy with `v2.6.1` (exact CSP, `FlagCompressed`, honest browser WASM vs. offline CLI threat model, OIDC/ForwardAuth/Passkeys `UV=1`, hash-chained audit log, SSRF-hardened alerts, SQLite WAL AIO), repaired changelog compare links, and updated local contributor verification commands.

---

## [2.6.0] - 2026-12-13

**S3 Storage Engine Optimizations** (adaptive Zstd compression in `0X40V2`, 1-RTT Range 206 header LRU cache, pre-upload SHA-256 instant dedup, S3 batch `DeleteObjects`, bounded `singleflight` thumbnail pool), **Photos Timeline** (pure-Go EXIF parser + portrait auto-rotate + videos + infinite cursor timeline + multi-select curation), **Branded Public Photo Galleries & Alerts** (Telegram / ntfy / HMAC Webhook + dynamic OpenGraph + signed Drop-Box receipts), and **CLI `v2.6`** (`0x40 bisync --watch`, `.0x40ignore`, stat-cache, streaming `stdin`, `0x40 rescue --s3`, `0x40 share --copy`, shell completions & `--json`).

### Added
- **S3 Engine & Adaptive Zstd (`backend/internal/crypto`, `storage`, `services`)**:
  - **Adaptive Zstd Compression (`FlagCompressed = 1 << 2` in `0X40V2`)**: automatically compresses compressible uploads (text, Markdown, JSON, SQL, CSV, logs, code, tar, SVG) via `klauspost/compress/zstd` before AES-256-GCM encryption only when shrinking >=10%, skipping already-compressed media & archives for O(1) seek performance; 100% backward-compatible with backend, WASM, and `0x40` CLI.
  - **128B `0X40V2` Header LRU Cache (`HeaderCache`, 2048 entries)**: eliminates redundant S3 header GETs so HTTP `Range 206` streaming & video seeks complete in 1 S3 round-trip.
  - **Pre-Upload SHA-256 Instant Deduplication (`POST /api/files/uploads/init`)**: detects exact user-owned SHA-256 + size matches before chunk transfer and performs instant CoW encrypted object copy (`200 OK`, `deduplicated: true`).
  - **S3 Batch `DeleteObjects` (`storage.DeleteBatch`)**: chunks up to 1,000 keys per S3 `DeleteObjects` API call across Empty Trash, Delete Folder, and Janitor GC; tuned S3 multipart uploader (`8 MiB` parts, concurrency `4`).
  - **Bounded `singleflight` Thumbnail Pool**: caps concurrent image decoding (`max(2, min(8, NumCPU))`) and coalesces duplicate thumbnail requests via `singleflight.Group`.
- **Photos Timeline & Pure-Go EXIF (`backend/internal/exif`, `frontend/pages/images`)**:
  - **Zero-Dependency Pure-Go JPEG EXIF Parser**: parses Little-Endian & Big-Endian TIFF/EXIF/GPS tags (`DateTimeOriginal`, camera Make/Model, dimensions, Orientation 1–8, decimal GPS coordinates) with strict bounds & loop safety.
  - **EXIF Orientation Auto-Rotate**: upright portrait JPEG thumbnails for iPhone/Android shots.
  - **Cursor-Paginated Media Timeline (`GET /api/files/media`)**: combines Photos & Videos sorted by `COALESCE(taken_at, created_at) DESC, id DESC` with infinite scroll (`IntersectionObserver`) and no 200-item ceiling.
  - **Media Lightbox & Curation**: inline HTML5 `<video>` playback, full EXIF & GPS metadata drawer (`i`), soft-delete (`Del`) with Undo toast & auto-advance, segmented `All / Photos / Videos` filter pills, and multi-select batch curation (Star, ZIP Download, Delete).
- **Branded Public Photo Gallery Shares, OpenGraph & Alerts**:
  - **Public Folder Photo Gallery (`GET /api/public/share/:token/thumbnail/:file_id`)**: responsive thumbnail gallery grid with Gallery/List toggle and inline Public Lightbox (`←`/`→`, `Esc`, Download) on shared folders, plus optional **Sender Notes** (`sender_note`, up to 500 chars) and custom **Instance Branding** (`GET /api/public/branding`).
  - **Dynamic OpenGraph Meta Injection (`internal/spa/og.go`)**: injects safe HTML-escaped `og:title`, `og:description`, and Twitter Card tags for public `/share/:token` and `/drop/:token` links without ever leaking locked share filenames or notes.
  - **Cryptographic Drop-Box Delivery Receipts**: HMAC-SHA256 signed receipt (`receipt_id`, UTC timestamp, SHA-256, PQ KEM fingerprint, signature) with 1-click `.txt` download on `DropBoxPage`.
  - **SSRF-Hardened Async Alerts (`NotificationService`)**: dispatches Drop-Box upload & Share download/burn alerts to **Webhook** (with `X-0x40-Signature` HMAC-SHA256), **ntfy**, and **Telegram Bot API**, configurable in Admin with **Send Test Alert** (`POST /api/admin/notifications/test`).
- **CLI `v2.6.0` (`cli/`)**:
  - **`0x40 bisync <local> <remote> [--watch] [--interval 5s] [--conflict keep-both|local|remote]`**: 3-way SHA-256 bidirectional sync with persistent `.0x40-bisync-state.json`, `.0x40ignore` gitignore-style exclusions, local `.0x40-statcache.json` (`mtime+size -> sha256`), and conflict copies.
  - **Streaming `stdin` (`0x40 put -`)**, pre-upload SHA-256 dedup, persistent resumable chunk sessions (`~/.config/0x40/uploads.json`), and HTTP `429 Retry-After` backoff.
  - **Offline S3 Disaster Recovery (`0x40 rescue --s3`)**: pure-Go AWS SigV4 `ListObjectsV2` + `GetObject` client rescuing encrypted archives straight from AWS S3, Cloudflare R2, MinIO, Backblaze B2, or Yandex Object Storage with zero running server.
  - **Ergonomics**: `0x40 share --copy` / `0x40 put --share --copy` clipboard support, `0x40 completion bash|zsh|fish`, global `--json` output across all commands, and `FlagCompressed` Zstd decryption.

---

## [2.5.0] - 2026-12-13

**Single-Container All-in-One** deployment (`SQLite WAL` + in-memory cache + `//go:embed` SPA + First-Run Setup Wizard), **Browser WASM Post-Quantum E2EE** (`X25519 + ML-KEM-768` + 1-click `.0x40enc` browser decrypt + Zero-Knowledge `#key=` share links), **OIDC/SSO + ForwardAuth + Passkeys (WebAuthn)**, **Tamper-Evident Hash-Chained Audit Log**, `/readyz`, and Prometheus `/metrics`.

### Added
- **Single-Container All-in-One (`Dockerfile.aio`, `docker-compose.aio.yml`, `-tags embedspa`)**:
  - Pure-Go **SQLite WAL** database driver (`DB_DRIVER=sqlite`, `CGO_ENABLED=0`, `PRAGMA journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`) alongside PostgreSQL, with dialect-portable Spotlight search, Storage stats, Duplicates, Folder moves, and Share/Drop-Box atomic counters.
  - **Zero-Redis In-Memory Cache Mode**: leaving `REDIS_HOST=""` (or `CACHE_DRIVER=memory`) activates thread-safe in-memory rate limiting, chunked upload session tracking, 2FA challenges/lockouts, WebDAV auth lockouts, and recent activity.
  - **`//go:embed` SPA & Auto-Bootstrapping Secrets (`entrypoint-aio.sh`)**: single binary serves the entire web UI + API + WebDAV on `:8080`, persisting auto-generated `JWT_SECRET` & `ENCRYPTION_KEY` in `/data/.0x40-secrets.env` (`chmod 600`) when unset.
  - **First-Run Web Setup Wizard (`/setup`, `/api/setup/status`, `POST /api/setup/init`)**: atomic first-admin creation & instance configuration that permanently locks with `409 Conflict` once initialized.
- **Browser WebAssembly Post-Quantum & Zero-Knowledge E2EE (`0x40-crypto.wasm`)**:
  - Compiled `backend/internal/crypto` (`0X40V2` AES-256-GCM + `X25519 + ML-KEM-768` NIST FIPS 203) to lazy-loaded WebAssembly (`0x40-crypto.wasm` + `wasm_exec.js`, `'wasm-unsafe-eval'` CSP).
  - **Client-Side PQ Drop-Boxes (`POST /api/public/drop/:token/init` + `X-0x40-PreEncrypted: 1`)**: browsers encrypt uploads locally with the recipient's `0x40_pqpub_...` key before uploading; server validates the `0X40V2` header, TLV hybrid KEM, recipient fingerprint, and exact ciphertext length without ever seeing plaintext.
  - **1-Click In-Browser `.0x40enc` Decryptor (`PQDecryptModal`)**: decrypt PQ E2EE files right inside the File Inspector or Explorer using an offline `0x40_pqsec_...` key or `recovery-kit.txt` (held strictly in tab memory), with SHA-256 verification, inline image/PDF/text preview, and local save.
  - **Zero-Knowledge `#key=` Share Links (`POST /api/shares/zk`)**: encrypt files in-browser with a random 256-bit key stored strictly in the URL `#key=` fragment (never transmitted to the server), auto-decrypted client-side in `DownloadPage` with preview, download, password lock, and Burn-After-Read support.
  - **Local Browser PQ Keygen**: Admin → Crypto & Maintenance generates `X25519 + ML-KEM-768` recovery keypairs locally in WebAssembly so private keys never touch the server.
- **OIDC / SSO, Fail-Closed ForwardAuth & Passkeys (WebAuthn)**:
  - **Pure-Go OIDC Discovery + PKCE (`S256`) + JWKS (`RS256` / `ES256`)**: works with Pocket ID, Authentik, Authelia, Keycloak, and Zitadel (`/api/auth/providers`, `/api/auth/oidc/login`, `/api/auth/oidc/callback`).
  - **Fail-Closed Reverse-Proxy ForwardAuth (`/api/auth/forward-login`)**: validates direct TCP `RemoteAddr` against `TRUSTED_PROXY_CIDRS` (never trusting spoofable `X-Forwarded-For`) before accepting `TRUSTED_PROXY_AUTH_HEADER`.
  - **FIDO2 / WebAuthn Passkeys (`github.com/go-webauthn/webauthn`)**: register & manage hardware keys / Touch ID / Windows Hello in Settings → Security & 2FA, and sign in passwordlessly (email-scoped or discoverable/usernameless) from `/login`.
- **Tamper-Evident Hash-Chained Audit Log & Production Observability**:
  - Append-only `audit_logs` table chaining every security event via `SHA-256(prev_hash || ts || actor || action || target || metadata)` with `GET /api/admin/audit`, `GET /api/admin/audit/verify`, `GET /api/auth/audit`, and an **Audit Log** tab in Admin with cryptographic chain verification.
  - Deep readiness probe `GET /readyz` (pings DB, Storage backend, and Redis/memory cache) and zero-dependency Prometheus exposition endpoint `GET /metrics` (guarded by `METRICS_TOKEN` or loopback/RFC1918).

---

## [2.4.0] - 2026-12-13

Critical reliability & security fixes, upgraded File Explorer UX, Spotlight operator search, SHA-256 Duplicate Inspector, inline CoW Markdown/code editor, and self-hosted typography (`Inter` + `JetBrains Mono`).

### Added
- **Upgraded File Explorer (`frontend/`)**:
  - Clickable sortable columns (`Name`, `Modified`, `Size`, folders always grouped first) and persisted **List / Grid View** toggle with 4-column cards.
  - Header **Select All** (with indeterminate state), folder checkboxes, `Shift+Click` range selection, and centered floating batch bar (`Move`, `Copy`, `Download ZIP`, `Delete`).
  - Right-click context menu & keyboard-accessible `⋯` menu (`Preview`, `Download`, `Inspect`, `Move to…`, `Copy to…`, `Version history`, `Share`, `Create Drop-Box`, `Rename`, `Star`, `Delete`).
  - Full keyboard navigation (`↑`/`↓`, `Enter`, `Space`, `F2`, `i`, `Delete`/`Backspace`, `Cmd/Ctrl+A`, `Esc`) and right-hand **File Inspector** slide-over drawer (metadata, SHA-256 copy, E2EE PQ fingerprint & ready-to-run `0x40 decrypt --object-key ...` CLI command).
  - Visual **Move / Copy Modal** (`POST /api/files/copy` with CoW object copy & quota enforcement) and **Inline Text / Markdown / Code Editor** (`PUT /api/files/:id/content`, saves automatic CoW version snapshot on edit, `Cmd/Ctrl+S`, `←`/`→` file stepping in Preview).
  - Non-blocking **Undo Toast** for single & batch soft-deletes and a unified **`ConfirmDialog`** replacing all native `window.confirm()` / `alert()` popups.
  - Recursive drag-and-drop folder uploads (`webkitGetAsEntry`) with a bounded 3-worker concurrent upload queue and OS-aware `⌘V`/`Ctrl+V` hints.
- **Spotlight Operator Search & SHA-256 Duplicate Inspector**:
  - Upgraded `/api/files/search` (`?q=...&limit=50`) with multi-word AND matching, folder results, and Spotlight operators (`type:pdf|image|video|audio|doc|archive|folder`, `>10mb`/`<1gb`, `is:e2ee`, `is:starred`, `in:<folder>`), wired to debounced `AbortController` requests and quick filter chips in `⌘K`.
  - New `GET /api/files/duplicates` endpoint and **Duplicate Files Modal** (accessible from Spotlight and sidebar Storage Widget) identifying exact SHA-256 duplicates, reclaimable bytes, and safe trashing of extras.
- **Self-Hosted Typography & Privacy**:
  - Bundled `@fontsource/inter` and `@fontsource/jetbrains-mono` directly into the SPA build, removing external Google Fonts CDN calls so air-gapped & LAN deployments stay fully private under strict first-party CSP.

### Fixed
- **Chunked Upload Rate Limit**: Moved chunk upload endpoints (`/api/files/uploads/*`) off the 100 req/min general API limiter onto a dedicated `2000 req/min` limiter so multi-gigabyte uploads never hit HTTP 429.
- **WebDAV S3 GET Amplification (`O(1)` Streaming)**: Replaced per-`Read()` range re-opening in `internal/webdav` with a persistent decrypted stream reader (cutting a 500 MB WebDAV download from ~8,192 S3 `GetObject` calls down to 1 stream) and added `OC-Checksum` / `X-OC-Mtime` headers.
- **Storage Stats Query & Composite Indexes**: Collapsed `GetStorageStats` from 7 sequential scans into a single SQL aggregate query and added composite PostgreSQL indexes on `(user_id, deleted_at, virtual_path)` and `(user_id, deleted_at, sha256)`.
- **Security & Operational Hardening**:
  - Rate-limited `POST /api/auth/2fa/disable` and consumed backup codes when used to disable 2FA.
  - Preserved PAT and 2FA backup-code verification across `ENCRYPTION_KEY` rotations via `ENCRYPTION_KEY_PREVIOUS` HMAC fallback.
  - Extended `JanitorService` to sweep abandoned `/tmp/0x40-uploads` chunk directories older than 24h.
  - Exposed `X-0x40-E2EE`, `X-0x40-PQ-Fingerprint`, and `X-0x40-Object-Key` headers in CORS and `object_key` on E2EE file JSON responses.
  - Fixed Unicode/Cyrillic/CJK folder path validation (`isValidPath`), `/favourites` nested folder opening, `PUID`/`PGID` startup speed in `backend/entrypoint.sh` (removed boot-time recursive `chown -R`), and WCAG AA contrast for `--text-tertiary`.

---

## [2.3.0] - 2026-12-13

Resilience, Post-Quantum Cryptography (`X25519 + ML-KEM-768`), Argon2id password hardening, Copy-on-Write file versioning, instant O(1) key rotation, and zero vendor lock-in (`0x40 rescue` & `0x40-migrate`).

### Added
- **Post-Quantum Hybrid KEM (`X25519 + ML-KEM-768`, Go 1.26 stdlib `crypto/mlkem`)**:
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

Native OS drive mounting via WebDAV, scoped Personal Access Tokens, and a standalone Go CLI (`0x40`).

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
  - Static Go binary (`cli/`), cross-compiled in GitHub Releases for `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, and `windows/amd64`.
  - Commands: `login`, `whoami`, `ls`, `mkdir`, `put` (resumable chunked uploads >5 MiB + Unix stdin piping `pg_dump db | 0x40 put - /backups/db.sql --share --ttl 1h --burn`), `get`, `rm`, `share`, and `sync` (SHA-256 delta sync with `--delete` and `--dry-run`).

### Fixed
- Pinned `actions/setup-go` in `ci.yml` and `release.yml` to `go-version: "1.26"` (latest `1.26.x` security patch release) so `govulncheck ./...` passes cleanly in CI.

---

## [2.1.0] - 2026-12-13

Zero-friction sharing, encrypted write-only file requests, instant clipboard uploads, and a photo timeline & lightbox.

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

## 1.0.0 - 2025-06-01

Initial public release of 0x40 Cloud (legacy v1 — end of life; upgrade to v2.0.0).

### Added
- Initial self-hosted cloud storage prototype with local disk file uploads, downloads, folders, trash, favorites, and basic file search.
- Basic JWT authentication, PostgreSQL metadata store, React + Vite web dashboard, Docker Compose stack, and early `0x40-cloud` terminal management utility.

[Unreleased]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.13.1...HEAD
[2.13.1]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.13.0...v2.13.1
[2.13.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.12.0...v2.13.0
[2.12.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.11.0...v2.12.0
[2.11.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.10.0...v2.11.0
[2.10.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.9.0...v2.10.0
[2.9.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.8.0...v2.9.0
[2.8.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.7.0...v2.8.0
[2.7.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.6.3...v2.7.0
[2.6.3]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.6.2...v2.6.3
[2.6.2]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.6.1...v2.6.2
[2.6.1]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.6.0...v2.6.1
[2.6.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/Dreamer0iQ/0x40-cloud/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/Dreamer0iQ/0x40-cloud/releases/tag/v2.0.0
