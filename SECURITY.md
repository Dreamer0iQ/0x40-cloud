# Security Policy — 0x40 Cloud v2 (`v2.6.3`)

Security is a foundational design goal of **0x40 Cloud v2**. This document describes the frozen `0X40V2` cryptographic format (including adaptive Zstd `FlagCompressed`), `HKDF-SHA256` key separation, honest post-quantum and Web Worker WebAssembly threat models (with build-time SHA-384 SRI), authentication (Argon2id, TOTP, OIDC, ForwardAuth, WebAuthn Passkeys), tamper-evident hash-chained audit logging, SSRF-hardened alerting, exact Content-Security-Policy (CSP), hardened single-container SQLite WAL AIO & multi-container runtime isolation (`read_only`, `tmpfs`, `pids_limit`, `mem_limit`), pinned CI/CD & container supply-chain provenance (SLSA attestations), S3 storage security, and responsible vulnerability disclosure.

---

## 1. Cryptographic Architecture (`0X40V2` & `HKDF-SHA256`)

All files and thumbnails stored by 0x40 Cloud v2 — whether on local disk or in S3-compatible object storage — are encrypted at rest using **streaming `AES-256-GCM` envelope encryption**.

### Master Key, `HKDF-SHA256` Domain Separation & O(1) Key Rotation
* Operators provide a single true **256-bit (32-byte)** random Master Key via `ENCRYPTION_KEY` in `.env` (or auto-generated into `/data/.0x40-secrets.env` with mode `0600` in AIO mode), encoded as **64 hexadecimal characters** (`openssl rand -hex 32`) or **base64 of 32 raw bytes**.
* The backend validates `ENCRYPTION_KEY` at startup and refuses to boot if the key is missing, shorter than 256 bits, all zeros, or matches any weak placeholder.
* **Zero-Downtime O(1) Master Key Rotation (`ENCRYPTION_KEY_PREVIOUS`)**: Rotating `ENCRYPTION_KEY` while setting the previous key in `ENCRYPTION_KEY_PREVIOUS` automatically re-wraps versioned storage KEKs, encrypted TOTP/notification secrets, and preserves PAT, backup-code, and audit-chain verification on startup without re-encrypting or re-uploading S3 objects.
* The raw Master Key is **never reused directly across unrelated primitives**. Instead, `HKDF-SHA256` (RFC 5869, protocol salt `0x40-cloud-v2-hkdf-salt`) derives cryptographically isolated 256-bit subkeys with explicit domain-separation labels defined in `backend/internal/crypto/hkdf.go` and service modules:

| HKDF Domain Label | Derived Key Purpose |
| --- | --- |
| `file-kek` | Legacy `KEKID = 0` Key-Encrypting-Key used to wrap per-file random 256-bit DEKs in `0X40V2` headers |
| `kek-wrap` | Wraps versioned random 256-bit storage KEKs (`encryption_keys`) in PostgreSQL or SQLite for O(1) Master Key Rotation |
| `totp-secret` | Encrypts user RFC 6238 TOTP 2FA secrets at rest (`AES-256-GCM` + contextual AAD) |
| `backup-pepper` | Secret key for `HMAC-SHA256` hashing of one-time 2FA recovery backup codes |
| `pat-pepper` | Secret key for `HMAC-SHA256` hashing of scoped Personal Access Tokens (`0x40_pat_*`) |
| `audit-chain-v1` | Secret key for `HMAC-SHA256` authentication of the tamper-evident `audit_logs` hash chain |
| `settings-secret-v1` | Encrypts notification secrets (`notify_webhook_secret`, `notify_telegram_bot_token`) at rest in `system_settings` (`AES-256-GCM` + AAD) |
| `passkey-dummy-id` | Derives deterministic synthetic WebAuthn credential IDs (`HMAC-SHA256`) to eliminate Passkey login enumeration |
| `oidc-state-v1` | Derives HMAC signing key (from `JWT_SECRET`) for OIDC state cookies and tokens |
| `share-access-v1` / `dropbox-access-v1` | Domain-separated keys for signed `HttpOnly` password-unlock cookies on public shares and Drop-Boxes |
| `dropbox-receipt-v1` | Domain-separated key for `HMAC-SHA256` cryptographic Drop-Box delivery receipts |

### Frozen `0X40V2` Object Stream Format
Every encrypted object starts with a frozen, self-describing **`0X40V2` header** followed by authenticated ciphertext chunks:

* **Fixed 128-Byte Base Header**:
  * `magic` (`8 B`, offset `0..8`): `0X40V2\x00\x00`
  * `version` (`2 B`, offset `8..10`): format version (`2`)
  * `chunk_size` (`4 B`, offset `10..14`): plaintext/compressed payload chunk size (default `65536` / 64 KiB; bounded strictly between `4096` bytes and `16 MiB` across backend, WASM, and `0x40` CLI)
  * `flags` (`2 B`, offset `14..16`): feature bitfield:
    * `bit 0` (`1 << 0` = `FlagE2EE`): payload DEK wrapped to an offline hybrid `X25519 + ML-KEM-768` public key (never unwrapped by server KEKs)
    * `bit 1` (`1 << 1` = `FlagExtHeader`): trailing TLV extension block present
    * `bit 2` (`1 << 2` = `FlagCompressed`): stream compressed with Zstd *before* `AES-256-GCM` encryption (applied adaptively only to compressible MIME types when size shrinks by ≥10%, skipped for media/archives to preserve O(1) Range seeking; decompressed transparently by backend, WASM, and `0x40` CLI with bounded Zstd window and expansion safeguards)
    * Unknown flag bits are rejected fail-closed.
  * `header_nonce` (`12 B`, offset `16..28`): random 96-bit nonce for DEK wrapping
  * `wrapped_dek` (`48 B`, offset `28..76`): 32-byte random per-file DEK encrypted with `AES-256-GCM` + 16-byte tag
  * `base_nonce` (`12 B`, offset `76..88`): random 96-bit base nonce combined deterministically with chunk sequence index
  * `plaintext_size` (`8 B`, offset `88..96`): exact unencrypted stream length (prevents silent truncation or trailing-data injection)
  * `kek_id` (`4 B`, offset `96..100`): `uint32` key-rotation identifier binding the object to the KEK version that wrapped its DEK (enabling non-destructive O(1) multi-KEK rotation)
  * `ext_header_len` (`4 B`, offset `100..104`): `uint32` length of an optional trailing **TLV (`Type || Length || Value`) extension block** (`0` bytes for standard files, capped at 64 KiB; carries `0x0001` `X25519+ML-KEM-768` KEM ciphertext and `0x0002` recipient fingerprint for offline-key PQ Drop-Boxes)
  * `reserved` (`24 B`, offset `104..128`): zero-padded reserved bytes for future compatibility
* **Full-Header AAD**:
  * When wrapping the per-file DEK, **all unencrypted header metadata fields** (`version`, `chunk_size`, `flags`, `base_nonce`, `plaintext_size`, `kek_id`, `ext_header_len`, and SHA-256 of any TLV extension bytes) together with the opaque object storage key (`users/<uid>/<uuid>.enc`) are bound into the `AES-256-GCM` Additional Authenticated Data (AAD).
  * Any bit-flip, version downgrade, `kek_id` swap, flag tampering, extension tampering, or cross-object header transplant fails tag verification before the DEK is released.

### Chunked `AES-256-GCM` & Authenticated Range Decryption
* Payload streams are partitioned into fixed **64 KiB chunks** (`DefaultChunkSize = 64 * 1024`), each encrypted with the file's unique DEK and a chunk-specific nonce derived from `base_nonce` + chunk index, producing a **16-byte GCM authentication tag** per chunk.
* Per-chunk AAD cryptographically binds the object storage key, chunk index, and final-chunk flag — preventing reordering, duplication, truncation, splicing, or cross-file chunk substitution.
* **Authenticated `HTTP 206 Partial Content` Streaming**: Seeking video/audio or serving range requests parses and authenticates the `0X40V2` header (accelerated via an in-memory 128 B header LRU cache), selects the matching `kek_id` from the live `KeyRing` in O(1), unwraps the DEK, fetches only the required ciphertext chunks from disk or S3 (`GetRange`), verifies every chunk's GCM tag, and streams only the requested bytes in constant memory.
* **Plaintext Integrity**: A streaming SHA-256 digest of plaintext is computed during upload and stored in metadata.
* **Hidden Storage Keys**: `ObjectKey` (except where needed for client-side E2EE decryption), `ThumbnailKey`, password hashes, wrapped KEKs, and backup-code digests are excluded from unauthorized API responses.

---

## 2. Post-Quantum Cryptography & Browser WASM Threat Model

0x40 Cloud uses Go `1.26.12` standard library cryptographic primitives (`crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`) across backend, `0x40` CLI, and the source-built browser WebAssembly module (`0x40-crypto.wasm`):

| Protection Layer | Algorithm / Primitive | Status | Practical Guarantee & Scope |
| --- | --- | --- | --- |
| **In Transit (Client ↔ Caddy)** | `TLS 1.3 X25519MLKEM768` (Go 1.26 / Caddy 2.9 stdlib) | **Active** | Hybrid classical + ML-KEM-768 key exchange mitigates Harvest-Now-Decrypt-Later (HNDL) traffic interception with modern clients. |
| **At Rest (Symmetric Data)** | `AES-256-GCM` (256-bit DEKs) + `HKDF-SHA256` | **Active** | Retains ~128-bit effective security against Grover's search algorithm (NIST-recommended symmetric strength). |
| **Disaster Recovery Manifest (`_0x40/manifest.enc`)** | Hybrid `X25519 + ML-KEM-768` (NIST FIPS 203) + `AES-256-GCM` (`0X40PQEN`) | **Active** | Seals the gzip-compressed catalog and all KEKs under an offline public key (`0x40_pqpub_...`). `0x40 rescue` recovers all files from raw S3 (`s3:GetObject`-only) or local storage without PostgreSQL/SQLite. |
| **Offline-Key PQ Drop-Boxes** | `0X40V2` `FlagE2EE \| FlagExtHeader` + TLV `X25519 + ML-KEM-768` | **Active** | Uploads are encapsulated directly to the owner's offline hybrid public key; the private key (`0x40_pqsec_...`) is never stored on the server. |
| **Browser WASM E2EE & `#key=` Shares (`0x40-crypto.wasm`)** | Source-built Go WASM in a dedicated Web Worker + build-time SHA-384 SRI (`0X40V2` + `X25519 + ML-KEM-768` + `#key=`) | **Active** | Encrypts/decrypts off the main UI thread in isolated Web Worker memory without sending plaintext or `#key=` fragments to server logs or object storage, verifying SHA-384 integrity digests before WASM instantiation. |

### Honest Threat Model: Browser WASM vs. Offline `0x40` CLI
* **Standard server-managed files** use server-held symmetric KEKs to enable web previews, thumbnails, search, and WebDAV, protecting against compromised disks, leaked S3 buckets, and passive storage exposure.
* **Browser WebAssembly E2EE (`0x40-crypto.wasm`)** runs inside a dedicated **Web Worker** (keeping cryptographic buffers and key operations isolated from the DOM main thread) and verifies **build-time SHA-384 Subresource Integrity (SRI)** hashes on `0x40-crypto.wasm` and `wasm_exec.js` before loading. Both `Dockerfile.aio` and `frontend/vite-project/Dockerfile` compile `0x40-crypto.wasm` reproducibly (`-trimpath -buildvcs=false -ldflags="-w -s -buildid="`) directly from Go source, and CI verifies committed `0x40-crypto.wasm` byte-for-byte (`cmp -s`) against exact Go `1.26.12`.
* **Limitation of Browser-Delivered Cryptography**: Because any web browser downloads HTML, JS, and `.wasm` assets from the server on every visit, a live attacker with **full root compromise of the VPS** could tamper with served frontend code (including embedded SRI digests) to intercept keys entered into the browser. **Full compromised-VPS resistance requires using the offline `0x40` CLI (`0x40 keygen`, `0x40 decrypt`, `0x40 get --pq-key`, `0x40 rescue`) on a trusted local machine** so private keys (`0x40_pqsec_...`) never enter a server-served browser origin.

---

## 3. Authentication, SSO, Passkeys, 2FA & Audit Logging

### Credentials, Argon2id, Timing-Oracle Defense & Cookies
* Passwords (user accounts, password-protected share links, and Drop-Boxes) are hashed with memory-hard **Argon2id** (RFC 9106 / OWASP profile: `m=65536` / 64 MiB, `t=3`, `p=1`, 128-bit random salt, 256-bit key, bounded concurrency semaphore to prevent OOM DoS) and verified via `subtle.ConstantTimeCompare`. Legacy `bcrypt` hashes remain verifiable and transparently upgrade to Argon2id on next login.
* **Login Timing-Oracle Defense**: Over-length passwords (`> 1024` bytes) are rejected uniformly before database lookup, and unknown-account login attempts execute a dummy **Argon2id** verification so response timing does not leak account existence.
* **Atomic First-Admin Lock & Setup Wizard**: Initial bootstrap acquires a database-level atomic lock/transaction before creating the first `admin` account; `/api/setup/init` permanently locks with `409 Conflict` once initialized.
* Session tokens are signed JWTs (`JWT_SECRET`, minimum 32 characters; `install.sh` generates 48 random bytes) stored in **`HttpOnly`**, `SameSite` cookies. `COOKIE_SECURE=auto` (default) sets `Secure` whenever TLS or `X-Forwarded-Proto: https` is detected.

### OIDC / SSO, Fail-Closed ForwardAuth & WebAuthn Passkeys
* **OIDC / SSO (`/api/auth/oidc/*`)**: Pure-Go OIDC discovery with mandatory **PKCE (`S256`)**, state/nonce validation, and **JWKS (`RS256` / `ES256`)** signature verification (compatible with Pocket ID, Authentik, Authelia, Keycloak, Zitadel, Google). `OIDC_AUTO_REGISTER` defaults to **`false`** (fail-closed) across Go backend config, Compose, and `.env.example`, and OIDC email auto-linking is blocked for admin, TOTP-enabled, Passkey-protected, or inactive accounts.
* **Fail-Closed ForwardAuth (`/api/auth/forward-login`)**: Disabled unless both `TRUSTED_PROXY_AUTH_HEADER` and `TRUSTED_PROXY_CIDRS` are configured. Strictly verifies the direct TCP `RemoteAddr` (never trusting spoofable `X-Forwarded-For`) against `TRUSTED_PROXY_CIDRS` (rejecting wildcard `0.0.0.0/0` / `::/0`; configure the exact proxy `/32`), and gates auto-provisioning via `TRUSTED_PROXY_AUTO_REGISTER` (`false` default).
* **FIDO2 / WebAuthn Passkeys**: Hardware security keys and platform authenticators enforce per-ceremony **User Verification (`UV=1`)** to require biometric/PIN confirmation alongside physical possession.

### CSRF Protection (`Sec-Fetch-Site` Guard & CORS)
* All cookie-authenticated state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) are protected by a **`Sec-Fetch-Site` CSRF guard** rejecting `cross-site` browser requests, layered with strict `CORS` allow-listing (`ALLOWED_ORIGINS`) and `SameSite` cookies. Cookie-less Bearer PAT (`0x40_pat_*`) and `/dav/*` WebDAV Basic Auth endpoints enforce explicit token scopes and cannot access admin, 2FA, session, or token-management endpoints.

### Stateful Session Revocation & Two-Factor Authentication (TOTP)
* Every login persists a `Session` record keyed by the JWT `jti` UUID alongside client IP, User-Agent, and last-seen metadata. Revocations are enforced immediately via Redis (multi-container) or in-memory cache (AIO) + database persistence.
* **RFC 6238 TOTP** secrets are encrypted at rest with `HKDF-SHA256` (`totp-secret`) + contextual AAD, protected by per-step replay tracking, and paired with `HMAC-SHA256` (`backup-pepper`) atomically consumed one-time recovery codes. Disabling 2FA is rate-limited and requires password + valid TOTP or backup code.

### Tamper-Evident Hash-Chained Audit Log
* Security-relevant events (logins, 2FA/Passkey changes, key rotations, shares, Drop-Boxes, PQ key/manifest actions, settings changes, and admin mutations) are written to an append-only `audit_logs` table authenticated with `HMAC-SHA256` (`audit-chain-v1`), preserving historical chain keys across `ENCRYPTION_KEY` rotations.
* Administrators can inspect and cryptographically verify the entire chain via `GET /api/admin/audit` and `GET /api/admin/audit/verify`.

---

## 4. Rate Limiting, Public Shares, SSRF-Hardened Alerts & Metrics

* **Rate Limiting**: Auth endpoints, 2FA verification/disable, WebDAV auth/operations, public share/Drop-Box unlocks, and general API routes enforce per-IP/per-key rate limits, while chunked uploads use a dedicated high-throughput limiter so multi-gigabyte uploads remain reliable.
* **Trusted Proxy IP Extraction (`GIN_TRUSTED_PROXIES`)**: Dedicated from ForwardAuth (`TRUSTED_PROXY_CIDRS`). AIO defaults to loopback (`127.0.0.1/8,::1/128`) so arbitrary LAN/bridge callers cannot spoof `X-Forwarded-For`; multi-container `docker-compose.yml` explicitly forwards Docker bridge ranges so Caddy's `X-Forwarded-For` header preserves real client IPs.
* **Protected Public Shares & Drop-Boxes**: High-entropy random tokens, optional Argon2id password locks (signed `HttpOnly` cookies), expiration timestamps, atomic download/file/byte limits, burn-after-read self-destruct, and automatic revocation of folder shares on folder deletion. Dynamic OpenGraph meta tag injection operates across both AIO / `SPA_DIR` mode and multi-container Caddy deployments (`Caddyfile` routes recognized social link-preview crawlers on `/share/*` and `/drop/*` to `backend:8080`), validating `og:url` against `ALLOWED_ORIGINS` and never leaking locked share filenames or sender notes.
* **SSRF-Hardened Async Alerts**: Webhook (`X-0x40-Signature` HMAC-SHA256), ntfy, and Telegram notifications encrypt stored secrets at rest and validate destination URLs and resolved IP addresses at dial time (blocking loopback, RFC1918 private, link-local, NAT64, multicast, and cloud metadata IPs to defend against DNS rebinding).
* **Observability (`/readyz` & `/metrics`)**: `/metrics` requires either a valid `Authorization: Bearer <METRICS_TOKEN>` or a loopback/RFC1918 peer address, and `Caddyfile` intentionally keeps `/metrics` internal-only by default.
* **Path Traversal Protection**: All virtual paths, folder names, and filenames are validated and sanitized; storage objects use opaque UUID keys (`users/<uid>/<uuid>.enc`).

---

## 5. Transport Security, Exact CSP, Container Hardening & Supply Chain

### Caddy 2.9 Automatic HTTPS & Exact SPA CSP
* Production deployments front all traffic with **Caddy 2.9** (`Caddyfile`), enabling automatic Let's Encrypt/ZeroSSL HTTPS with TLS 1.3 (`X25519MLKEM768`), HTTP/3 (QUIC), and HSTS when `DOMAIN` is set.
* `Caddyfile` (multi-container), `frontend/vite-project/nginx.conf` (standalone frontend container), and `backend/internal/spa/spa.go` (AIO embedded SPA) enforce the exact hardened **Content-Security-Policy (CSP)** with **zero `'unsafe-inline'` or `blob:` in `script-src`**:
  ```text
  default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; connect-src 'self' blob:; worker-src 'self' blob:; object-src 'none'; frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
  ```
* Additional security headers enforced globally: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`, and `-Server`.

### Multi-Container Compose & Single-Container SQLite WAL AIO Hardening
* **Immutable Container Application Layer (`Dockerfile.aio`, `backend/Dockerfile`)**: `/app`, server binaries (`/app/0x40-server`, `/app/server`, `/app/0x40-migrate`), and entrypoint scripts remain owned strictly by `root:root` (`0755` for directories/scripts, `0555` for binaries). Only writable data paths (`/data` in AIO; `/app/storage` and `/tmp/0x40-uploads` in multi-container) are owned by `appuser` (`0700`), preventing unprivileged-to-root container escalation on restart or `docker exec`. Run `0x40-migrate` unprivileged with `--user 1000:1000`.
* **Read-Only Root Filesystems, `tmpfs` & Resource Bounds (`docker-compose.yml`, `docker-compose.aio.yml`)**:
  * Every service runs with `read_only: true`, explicit bounded `tmpfs` scratch mounts (`/tmp` with `noexec,nosuid` or `nosuid,nodev` on `backend`, `/var/run/postgresql` on `postgres`, and `/var/cache/nginx` + `/var/run` on `frontend`), `pids_limit` fork-bomb caps (`128`–`512`), and configurable `mem_limit` bounds (`POSTGRES_MEM_LIMIT`, `REDIS_MEM_LIMIT`, `BACKEND_MEM_LIMIT`, `FRONTEND_MEM_LIMIT`, `CADDY_MEM_LIMIT`, `AIO_MEM_LIMIT`).
* **Multi-Container (`docker-compose.yml`)**:
  * **Zero Internal Ports Exposed**: PostgreSQL 16 (`scram-sha-256`), Redis 7 (password written to a mode `0600` temp config file — never exposed in CLI `--requirepass` argv — plus `REDISCLI_AUTH`), Backend, and Frontend communicate solely over the internal `0x40-network` bridge; only Caddy binds host ports `80`/`443`.
  * **Runtime Hardening**: `security_opt: ["no-new-privileges:true"]` across all services, `cap_drop: [ALL]` on the unprivileged Nginx frontend, and minimal capabilities (`CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`) on the backend container for Phase-1 volume setup before `su-exec` privilege drop.
  * **Mandatory Secrets**: `${VAR:?required}` assertions for `DB_PASSWORD`, `REDIS_PASSWORD`, `JWT_SECRET`, and `ENCRYPTION_KEY`.
  * **Unprivileged Runtime (`backend/entrypoint.sh`)**: Strictly validates `PUID`/`PGID` as canonical non-zero decimal integers in `[1, 65534]` (falling back to `1000`), refuses symlinks (`[ ! -L ]` + `chown -Rh`), drops root via `su-exec` with fail-closed `id -u != 0 && id -g != 0` verification, and sets `umask 077` before exec.
* **Single-Container All-in-One (`Dockerfile.aio`, `docker-compose.aio.yml`)**:
  * Binds to loopback by default (`${BIND_ADDR:-127.0.0.1}:${PORT:-8080}:8080`) with `read_only: true`, `no-new-privileges:true`, `pids_limit: 512`, `mem_limit`, and minimal capabilities (`CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`).
  * Pure-Go **SQLite WAL** (`DB_DRIVER=sqlite`, `CGO_ENABLED=0`, `PRAGMA journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`) + in-memory cache + embedded SPA.
  * **Privilege-Drop Before Secret Parsing (`backend/entrypoint-aio.sh`)**: Starts as root only long enough to ensure `/data` ownership (`chown -Rh`, rejecting symlinks) for canonical non-zero `PUID:PGID` (`[1, 65534]`), immediately re-execs via `su-exec`, verifies fail-closed `uid != 0 && gid != 0`, keeps `umask 077` active through `exec` (`0700` on `/data`, `0600` on `/data/0x40.db` + `-wal`/`-shm`), reads `/data/.0x40-secrets.env` strictly as data (never shell `source`/`.`), and never persists externally supplied `ENCRYPTION_KEY`/`JWT_SECRET` environment variables to disk.
* **Host Installer (`install.sh`) & Management TUI**: Rejects symlink `.env`/storage paths, writes `.env` truly atomically (`mktemp` + `umask 077` + `chmod 600` + `mv`, escaping `$` as `$$` for Compose safety), validates `DOMAIN` (RFC 1123) and public IP detection, avoids printing secret prefixes/suffixes, safely escapes install paths via `printf '%q'` in `/usr/local/bin/0x40-cloud`, and defaults to pinned release tags and `DISABLE_REGISTRATION=true`.

### Supply-Chain Pinning & SLSA Build Provenance
* **Immutable GitHub Actions SHAs**: Every `uses:` step in `.github/workflows/ci.yml`, `docker-publish.yml`, and `release.yml` is pinned to a 40-character commit SHA with `persist-credentials: false`, and Go jobs lock `go-version: "1.26.12"` (`check-latest: false`) alongside byte-for-byte `0x40-crypto.wasm` verification (`cmp -s`).
* **Pinned Multi-Arch Container Digests**: Every `FROM` directive in `Dockerfile.aio`, `backend/Dockerfile`, `frontend/vite-project/Dockerfile`, and `management/Dockerfile`, as well as `postgres`, `redis`, and `caddy` in `docker-compose.yml`, is pinned to a verified multi-arch OCI index `@sha256:` digest.
* **SLSA Build Provenance Attestations**: Tagged releases (`release.yml`) emit signed SLSA build provenance attestations (`actions/attest-build-provenance`) for all cross-compiled `0x40-*` binaries and `SHA256SUMS.txt`, verifiable offline or via `gh attestation verify`.

---

## 6. S3-Compatible Object Storage Security

When `STORAGE_BACKEND=s3` is configured (AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud, Selectel, or custom S3):

1. **Encrypted Before Leaving Your Server**: Every file and thumbnail is encrypted with `0X40V2` `AES-256-GCM` envelope encryption *before* bytes leave 0x40 Cloud. The S3 provider only stores opaque ciphertext under `users/<uid>/<uuid>.enc` and never sees plaintext content or original filenames.
2. **Separation of Custody**: Exposure of S3 credentials or a misconfigured bucket alone cannot decrypt stored objects without the Master `ENCRYPTION_KEY` held on the 0x40 Cloud host (or the offline PQ recovery key for `FlagE2EE` files / `_0x40/manifest.enc`).
3. **Recommended S3 Hardening**:
   * **Block all public access** on the target bucket.
   * Use an **HTTPS** endpoint URL (`https://...`) for all remote S3 providers.
   * Create a **dedicated least-privilege IAM user/token** scoped strictly to the target bucket (and optional `S3_PREFIX/*`) with only `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`, and `s3:ListBucket` permissions. Note that offline `0x40 rescue --s3` works even with a read-only `s3:GetObject`-only IAM policy.
   * Align bucket versioning or lifecycle rules with your retention policy (permanent deletes in 0x40 Cloud issue `DeleteObject` / batch `DeleteObjects`).

---

## 7. Operational Hardening Checklist

Before exposing an instance to the public internet:

- [ ] Set a real domain in `.env` (`DOMAIN=cloud.example.com`) so Caddy enables automatic HTTPS (TLS 1.3 + HSTS) and `COOKIE_SECURE=auto` enforces `Secure` cookies.
- [ ] Verify `.env` permissions are `600` (`chmod 600 .env`) and back up `.env` (or `/data/.0x40-secrets.env` in AIO mode) in an encrypted password manager. **Losing `ENCRYPTION_KEY` makes all encrypted files permanently unrecoverable.**
- [ ] Pin a stable release tag in `.env` (e.g., `IMAGE_TAG=v2.6.3`) rather than `:edge` or `:latest` for production workloads.
- [ ] Complete the First-Run Setup Wizard immediately to create the initial `admin` account, enroll **2FA (TOTP)** and/or a **Passkey**, store backup codes offline, and keep `DISABLE_REGISTRATION=true` for private deployments.
- [ ] Generate an offline hybrid PQ recovery key (`0x40 keygen --out recovery-kit.txt`) and configure the public key in Admin → Crypto & Maintenance so `_0x40/manifest.enc` enables server-less S3/local disaster recovery.
- [ ] Keep `OIDC_AUTO_REGISTER=false` and `TRUSTED_PROXY_AUTO_REGISTER=false` unless your upstream IdP/proxy strictly restricts group membership, and narrow `TRUSTED_PROXY_CIDRS` to the exact proxy `/32`.
- [ ] Configure a host firewall (e.g. `ufw`) allowing only SSH and ports `80`/`443` (TCP + UDP 443 for HTTP/3); in AIO mode keep `BIND_ADDR=127.0.0.1` behind a TLS reverse proxy.
- [ ] Keep Docker images patched (`docker compose pull && docker compose up -d`) and regularly back up both the database (`postgres_data` or `/data/0x40.db`) and encrypted object store (`./backend/storage` or S3 bucket).

---

## 8. Supported Versions & Vulnerability Disclosure

| Version | Security Updates |
| --- | --- |
| **v2.6.x (current)** | Actively supported |
| **v2.0.x – v2.5.x** | Upgrade to `v2.6.3+` |
| **v1.x** | End of life — upgrade to v2 |

### Reporting a Vulnerability

**Please do not report security vulnerabilities in public GitHub issues or pull requests.**

Please report suspected vulnerabilities privately using **GitHub Security Advisories**:
1. Open the repository's **Security** tab → **Advisories** → **Report a vulnerability** (`https://github.com/Dreamer0iQ/0x40-cloud/security/advisories/new`).
2. Include:
   * A clear description of the vulnerability and potential security impact.
   * Step-by-step reproduction instructions, proof-of-concept request/payload, or affected file paths.
   * Environment details (release tag / Docker image tag / commit SHA, storage backend, deployment topology).

### Response Commitments
* **Acknowledgment**: Within **72 hours** of receiving a report.
* **Triage & Assessment**: Within **7 days**, including severity classification and remediation plan.
* **Coordinated Disclosure**: We ask for reasonable time to release a fix and notify operators before public disclosure, and we gladly credit reporters who wish to be acknowledged.
