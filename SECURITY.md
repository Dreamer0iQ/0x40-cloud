# Security Policy — 0x40 Cloud v2

Security is a foundational design goal of **0x40 Cloud v2**. This document describes the frozen `0X40V2` cryptographic format, `HKDF-SHA256` key separation, honest post-quantum posture, authentication and CSRF defenses, transport/container isolation, S3 storage security model, operational hardening guidance, and responsible vulnerability disclosure process.

---

## 1. Cryptographic Architecture (`0X40V2` & `HKDF-SHA256`)

All files and thumbnails stored by 0x40 Cloud v2 — whether on local disk or in S3-compatible object storage — are encrypted at rest using **streaming `AES-256-GCM` envelope encryption**.

### Master Key & `HKDF-SHA256` Domain Separation
* Operators provide a single true **256-bit (32-byte)** random Master Key via `ENCRYPTION_KEY` in `.env`, encoded as **64 hexadecimal characters** (`openssl rand -hex 32`) or **base64 of 32 raw bytes**.
* The backend validates `ENCRYPTION_KEY` at startup and refuses to boot if the key is missing, shorter than 256 bits, all zeros, or matches any weak placeholder.
* The raw Master Key is **never reused directly across unrelated primitives**. Instead, `HKDF-SHA256` (RFC 5869, protocol salt `0x40-cloud-v2-hkdf-salt`) derives cryptographically isolated 256-bit subkeys with explicit domain-separation labels:

| HKDF Domain Label | Derived Key Purpose |
| --- | --- |
| `file-kek` | Legacy `KEKID = 0` Key-Encrypting-Key used to wrap per-file random 256-bit DEKs in `0X40V2` headers |
| `kek-wrap` | Wraps versioned random 256-bit storage KEKs (`encryption_keys`) in PostgreSQL for O(1) Master Key Rotation |
| `totp-secret` | Encrypts user RFC 6238 TOTP 2FA secrets at rest in PostgreSQL (`AES-256-GCM` + contextual AAD) |
| `backup-pepper` | Secret key for `HMAC-SHA256` hashing of one-time 2FA recovery backup codes |
| `pat-pepper` | Secret key for `HMAC-SHA256` hashing of scoped Personal Access Tokens (`0x40_pat_*`) |
| `manifest` | Dedicated key domain for authenticated encrypted metadata and backup manifests |

### Frozen `0X40V2` Object Stream Format
Every encrypted object starts with a frozen, self-describing **`0X40V2` header** followed by authenticated ciphertext chunks:

* **Fixed 128-Byte Base Header**:
  * `magic` (`8 B`, offset `0..8`): `0X40V2\x00\x00`
  * `version` (`2 B`, offset `8..10`): format version (`2`)
  * `chunk_size` (`4 B`, offset `10..14`): plaintext chunk size (default `65536` / 64 KiB; bounded by 16 MiB safety cap)
  * `flags` (`2 B`, offset `14..16`): feature bitfield (`bit 0 = FlagE2EE`, `bit 1 = FlagExtHeader`; unknown flags rejected)
  * `header_nonce` (`12 B`, offset `16..28`): random 96-bit nonce for DEK wrapping
  * `wrapped_dek` (`48 B`, offset `28..76`): 32-byte random per-file DEK encrypted with `AES-256-GCM` + 16-byte tag
  * `base_nonce` (`12 B`, offset `76..88`): random 96-bit base nonce combined deterministically with chunk sequence index
  * `plaintext_size` (`8 B`, offset `88..96`): exact unencrypted file length (prevents silent truncation or trailing-data injection)
  * `kek_id` (`4 B`, offset `96..100`): `uint32` key-rotation identifier binding the object to the KEK version that wrapped its DEK (enabling non-destructive O(1) multi-KEK rotation)
  * `ext_header_len` (`4 B`, offset `100..104`): `uint32` length of an optional trailing **TLV (`Type || Length || Value`) extension block** (`0` bytes for standard files, capped at 64 KiB; carries `0x0001` `X25519+ML-KEM-768` KEM ciphertext and `0x0002` recipient fingerprint for offline-key PQ Drop-Boxes)
  * `reserved` (`24 B`, offset `104..128`): zero-padded reserved bytes for future compatibility
* **Full-Header AAD**:
  * When wrapping the per-file DEK, **all unencrypted header metadata fields** (`version`, `chunk_size`, `flags`, `base_nonce`, `plaintext_size`, `kek_id`, `ext_header_len`, and SHA-256 of any TLV extension bytes) together with the opaque object storage key (`users/<uid>/<uuid>.enc`) are bound into the `AES-256-GCM` Additional Authenticated Data (AAD).
  * Any bit-flip, version downgrade, `kek_id` swap, extension tampering, or cross-object header transplant fails tag verification before the DEK is released.

### Chunked `AES-256-GCM` & Authenticated Range Decryption
* Plaintext streams are partitioned into fixed **64 KiB chunks** (`DefaultChunkSize = 64 * 1024`), each encrypted with the file's unique DEK and a chunk-specific nonce derived from `base_nonce` + chunk index, producing a **16-byte GCM authentication tag** per chunk.
* Per-chunk AAD cryptographically binds the object storage key, chunk index, and final-chunk flag — preventing reordering, duplication, truncation, splicing, or cross-file chunk substitution.
* **Authenticated `HTTP 206 Partial Content` Streaming**: Seeking video/audio or serving range requests parses and authenticates the `0X40V2` header, selects the matching `kek_id` from the live `KeyRing` in O(1), unwraps the DEK, fetches only the required ciphertext chunks from disk or S3 (`GetRange`), verifies every chunk's GCM tag, and streams only the requested bytes in constant memory.
* **Plaintext Integrity**: A streaming SHA-256 digest of plaintext is computed during upload and stored in metadata.
* **Hidden Storage Keys**: `ObjectKey`, `ThumbnailKey`, password hashes, wrapped KEKs, and backup-code digests are marked `json:"-"` and never serialized to API responses.

---

## 2. Post-Quantum Cryptography Posture

0x40 Cloud takes an honest, standards-based approach to Post-Quantum Cryptography (PQC) built strictly on Go 1.26 standard library primitives (`crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`):

| Protection Layer | Algorithm / Primitive | Status | Practical Guarantee |
| --- | --- | --- | --- |
| **In Transit (Client ↔ Caddy)** | `TLS 1.3 X25519MLKEM768` (Go 1.26 / Caddy 2.9 stdlib) | **Active** | Hybrid classical + ML-KEM-768 key exchange mitigates Harvest-Now-Decrypt-Later (HNDL) traffic interception when paired with modern browsers/clients. |
| **At Rest (Symmetric Data)** | `AES-256-GCM` (256-bit DEKs) + `HKDF-SHA256` | **Active** | Retains a ~128-bit effective security level against Grover's quantum search algorithm (NIST-recommended symmetric strength). |
| **Disaster Recovery Manifest (`_0x40/manifest.enc`)** | Hybrid `X25519 + ML-KEM-768` (NIST FIPS 203) + `AES-256-GCM` (`0X40PQEN`) | **Active in v2.3** | A single ~1.2 KiB hybrid PQ envelope seals the gzip-compressed catalog and all KEKs under an offline public key (`0x40_pqpub_...`). `0x40 rescue` recovers all files from raw S3/local storage without PostgreSQL. |
| **Offline-Key PQ Drop-Boxes** | `0X40V2` `FlagE2EE \| FlagExtHeader` + TLV `X25519 + ML-KEM-768` | **Active in v2.3** | Anonymous uploads are encapsulated directly to the owner's offline hybrid public key; the private key (`0x40_pqsec_...`) never touches the server, so even a full VPS compromise cannot decrypt received files. |

*Note: Standard server-managed files use server-held symmetric KEKs to enable web previews, thumbnails, search, and WebDAV, protecting against compromised disks, S3 buckets, and passive storage leaks. Only `FlagE2EE` offline-key PQ Drop-Box files remain undecryptable if the live VPS host itself is compromised while running.*

---

## 3. Authentication, 2FA, Session Revocation & Request Hardening

### Credentials, Argon2id, Timing-Oracle Defense & Cookies
* Passwords (user accounts, password-protected share links, and Drop-Boxes) are hashed with memory-hard **Argon2id** (RFC 9106 / OWASP profile: `m=65536` / 64 MiB, `t=3`, `p=1`, 128-bit random salt, 256-bit key, bounded concurrency semaphore to prevent OOM DoS) and verified via `subtle.ConstantTimeCompare`. Legacy `bcrypt` hashes from v1/v2.0–v2.2 remain verifiable and are transparently upgraded to Argon2id on the user's next successful login.
* **Login Timing-Oracle Defense**: When authentication is attempted for a non-existent user, the backend executes a full dummy **Argon2id** verification against a precomputed hash so response latency does not leak whether an account exists.
* **Atomic First-Admin Lock**: Initial system bootstrap acquires a database-level atomic lock/serialized transaction before checking user count and assigning the `admin` role, eliminating race conditions where concurrent first-registration requests could create multiple admins or hijack administrative privileges.
* Session tokens are signed JWTs (`JWT_SECRET`, minimum 32 characters; `install.sh` generates 48 random bytes via `openssl rand -base64 48`) stored in **`HttpOnly`**, `SameSite` cookies. `COOKIE_SECURE=auto` (default) sets the `Secure` flag whenever TLS or `X-Forwarded-Proto: https` is detected.

### CSRF Protection (`Sec-Fetch-Site` Guard & CORS)
* All cookie-authenticated state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) are protected by a **`Sec-Fetch-Site` CSRF guard** that rejects `cross-site` requests from modern browsers, layered on top of strict `CORS` origin allow-listing (`ALLOWED_ORIGINS`) and `SameSite` cookies. Cookie-less Bearer PAT and `/dav/*` WebDAV Basic Auth endpoints bypass cookie CSRF while enforcing explicit token scopes.

### Stateful Session Revocation
* Every login persists a `Session` record in PostgreSQL keyed by the JWT `jti` UUID alongside client IP, User-Agent, and last-seen metadata.
* Revoked session IDs are recorded in PostgreSQL and cached in **Redis** for immediate enforcement:
  * **Logout** (`POST /api/auth/logout`) immediately revokes the current session and clears the auth cookie.
  * **Session Management** (`GET /api/auth/sessions`, `DELETE /api/auth/sessions/:id`, `DELETE /api/auth/sessions`) lists active sessions and terminates individual or all other sessions instantly.
  * **Password Change** (`POST /api/auth/change-password`) supports revoking all other active sessions upon credential change.

### Two-Factor Authentication (TOTP)
* Standards-compliant **RFC 6238 TOTP** (`POST /api/auth/2fa/setup`, `/verify`, `/disable`) with secrets encrypted at rest using the `HKDF-SHA256` `totp-secret` key and contextual AAD.
* **TOTP Replay Protection**: Validated TOTP time-steps are tracked (via Redis / persistent last-used step) so a previously accepted 6-digit code cannot be replayed within its 30-second window (or skew window).
* **HMAC-SHA256 Recovery Backup Codes**: One-time recovery codes generated on enrollment are keyed with the HKDF-derived `backup-pepper` via `HMAC-SHA256`, verified in constant time (`hmac.Equal`), and atomically consumed upon first use.
* Login with 2FA requires completing a short-lived `challenge_token` flow (`POST /api/auth/login` → `POST /api/auth/login/2fa`) before a session cookie is issued; disabling 2FA requires both the account password and a valid TOTP/backup code.

### Access Control & Registration Lockdown
* Role-based access control (`admin` / `user`) protects `/api/admin/*` routes.
* Public account creation can be disabled via `DISABLE_REGISTRATION=true` in `.env`, the `0x40-cloud` Management TUI, or the Admin UI.

---

## 4. Rate Limiting & Public Share Protection

* **Rate Limiting**: Authentication endpoints (`/api/auth/login`, `/api/auth/login/2fa`, `/api/auth/register`), public share unlock endpoints, and general API routes enforce rate limits to throttle brute-force, credential stuffing, and enumeration.
* **Protected Public Shares**:
  * High-entropy random share tokens.
  * Optional **password protection**: unlocked via `POST /api/public/share/:token/unlock`, issuing a signed `HttpOnly` cookie scoped to that share (`share_access_<token>`).
  * Optional **expiration timestamps**, **atomic download-count limits**, and **preview toggles** (`allow_preview`).
  * Supports single files and folders (recursive ZIP streaming) without exposing internal storage keys or unrelated files.
* **Path Traversal Protection**: All virtual paths, folder names, and filenames are validated and sanitized; storage objects use opaque UUID keys (`users/<uid>/<uuid>.enc`).

---

## 5. Transport Security, CSP & Container Isolation (Caddy 2.9 + Docker)

### Caddy 2.9 Automatic HTTPS, CSP & Headers
* Production deployments front all traffic with **Caddy 2.9** (`Caddyfile`).
* Setting `DOMAIN=cloud.example.com` automatically provisions and renews **Let's Encrypt / ZeroSSL** TLS certificates with TLS 1.3 (`X25519MLKEM768` hybrid key exchange), HTTP/3 (QUIC), automatic HTTP → HTTPS redirection, and `Strict-Transport-Security` (HSTS) on HTTPS requests.
* Hardened HTTP response headers applied globally:
  * **Content-Security-Policy (CSP)**: restricts script, style, frame, object, and base origins (`frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`) to mitigate XSS and clickjacking.
  * `X-Content-Type-Options: nosniff`
  * `X-Frame-Options: DENY`
  * `Referrer-Policy: strict-origin-when-cross-origin`
  * `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`
  * `Server` header stripped (`-Server`).

### Network & Runtime Hardening
* **Zero Internal Ports Exposed**: In `docker-compose.yml`, PostgreSQL (`0x40-postgres`), Redis (`0x40-redis`), Backend (`0x40-backend`), and Frontend (`0x40-frontend`) communicate exclusively over the isolated `0x40-network` bridge with **no host port bindings**. Only Caddy binds host ports (`80` / `443`).
* **Database & Cache Authentication**: PostgreSQL enforces `scram-sha-256` with a mandatory random `DB_PASSWORD`; Redis requires `--requirepass` with a mandatory random `REDIS_PASSWORD` and uses `REDISCLI_AUTH` in healthchecks to avoid exposing secrets in process arguments.
* **No Weak Compose Defaults**: `docker-compose.yml` uses `${VAR:?required}` assertions for `DB_PASSWORD`, `REDIS_PASSWORD`, `JWT_SECRET`, and `ENCRYPTION_KEY`.
* **Unprivileged Execution**: Backend runs as non-root UID `1000` (`su-exec`); Frontend runs unprivileged Nginx on internal port `8080`.
* **Host File Permissions**: `install.sh` and the Management TUI enforce `chmod 600 .env` and `chmod 700 ./backend/storage` (owner `1000:1000`).

---

## 6. S3-Compatible Object Storage Security

When `STORAGE_BACKEND=s3` is configured (AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud, Selectel, or custom S3):

1. **Encrypted Before Leaving Your Server**: Every file and thumbnail is encrypted with `0X40V2` `AES-256-GCM` envelope encryption *before* bytes leave the 0x40 Cloud backend. The S3 provider only stores opaque ciphertext under `users/<uid>/<uuid>.enc` and never sees plaintext content or original filenames.
2. **Separation of Custody**: Exposure of S3 credentials or a misconfigured bucket alone cannot decrypt stored objects without the Master `ENCRYPTION_KEY` held on the 0x40 Cloud host.
3. **Recommended S3 Hardening**:
   * **Block all public access** on the target bucket.
   * Use an **HTTPS** endpoint URL (`https://...`) for all remote S3 providers.
   * Create a **dedicated least-privilege IAM user/token** scoped strictly to the target bucket (and optional `S3_PREFIX/*`) with only `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`, and `s3:ListBucket` permissions.
   * Align bucket versioning or lifecycle rules with your retention policy (permanent deletes in 0x40 Cloud issue `DeleteObject`).

---

## 7. Operational Hardening Checklist

Before exposing an instance to the public internet:

- [ ] Set a real domain in `.env` (`DOMAIN=cloud.example.com`) so Caddy enables automatic HTTPS (TLS 1.3 + HSTS) and `COOKIE_SECURE=auto` enforces `Secure` cookies.
- [ ] Verify `.env` permissions are `600` (`chmod 600 .env`) and back up `.env` in an encrypted password manager. **Losing `ENCRYPTION_KEY` makes all encrypted files permanently unrecoverable.**
- [ ] Pin a stable release tag in `.env` (e.g., `IMAGE_TAG=v2.0.0` or `latest`) rather than `:edge` for production workloads.
- [ ] Register the first account immediately (atomic admin lock assigns `admin`), enroll **2FA (TOTP)**, store backup codes offline, and set `DISABLE_REGISTRATION=true` for private deployments.
- [ ] Configure a host firewall (e.g. `ufw`) allowing only SSH and ports `80`/`443` (TCP + UDP 443 for HTTP/3).
- [ ] Keep Docker images patched (`docker compose pull && docker compose up -d`) and regularly back up both PostgreSQL (`postgres_data`) and your encrypted object store (`./backend/storage` or S3 bucket).

---

## 8. Supported Versions & Vulnerability Disclosure

| Version | Security Updates |
| --- | --- |
| **v2.x (current)** | Actively supported |
| **v1.x** | End of life — upgrade to v2.0.0+ |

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
