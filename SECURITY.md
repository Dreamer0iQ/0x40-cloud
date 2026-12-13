# Security Policy — 0x40 Cloud v2

Security is a foundational design goal of **0x40 Cloud v2**. This document describes the cryptographic architecture, authentication and session controls, network isolation, S3 storage security model, operational hardening guidance, and responsible vulnerability disclosure process.

---

## 1. Cryptographic Architecture (Envelope Encryption)

All files stored by 0x40 Cloud v2 — whether on local disk or in S3-compatible object storage — are encrypted at rest using **AES-256-GCM envelope encryption with chunked streaming**.

### Master Key (KEK)
* Configured via `ENCRYPTION_KEY` in `.env`.
* Requires a true **256-bit (32-byte)** random key encoded as either **64 hexadecimal characters** (`openssl rand -hex 32`) or **base64 encoding of 32 raw bytes**.
* The backend validates `ENCRYPTION_KEY` at startup and refuses to boot if the key is missing, shorter than 256 bits, all zeros, or matches any known weak/default placeholder.

### Per-File Data Encryption Key (DEK) & Stream Header
* Every uploaded object receives a freshly generated, cryptographically random **256-bit DEK** (`crypto/rand`).
* The DEK is wrapped (encrypted) using the Master KEK with AES-256-GCM and stored inside a fixed **128-byte authenticated header** (`HeaderSize = 128`) prepended to the encrypted object.
* Rotating a file or deleting an object destroys its unique DEK alongside the ciphertext; compromise of one file's DEK cannot decrypt any other file.

### Chunked AES-256-GCM & Additional Authenticated Data (AAD)
* Plaintext streams are split into fixed **64 KiB chunks** (`DefaultChunkSize = 64 * 1024`), each encrypted with AES-256-GCM producing a **16-byte authentication tag** (`GCMTagSize = 16`).
* Every chunk uses a unique nonce derived/bound to its chunk index, eliminating nonce reuse across multi-gigabyte uploads.
* **Additional Authenticated Data (AAD)** cryptographically binds both the stream header and every chunk to the object's storage key (`users/<uid>/<uuid>.enc`) and chunk sequence number. Any attempt to reorder, truncate, duplicate, splice, or swap chunks across objects fails GCM tag verification before plaintext is released.
* **Authenticated Range Decryption (`HTTP 206`)**: Media streaming and partial downloads read the 128-byte header, unwrap the DEK, fetch only the required ciphertext chunks from disk or S3 (`GetRange`), verify every chunk's GCM authentication tag, and stream only the requested byte range — with constant memory overhead.
* **Integrity Checksum**: Plaintext SHA-256 hashes are calculated during streaming encryption and recorded in metadata.

### Sensitive Metadata at Rest
* Per-user TOTP 2FA secrets are encrypted before database storage using AES-256-GCM with contextual AAD (`EncryptBytes` / `DecryptBytes`).
* Storage object keys (`ObjectKey`, `ThumbnailKey`) and password/backup-code hashes are marked `json:"-"` and never exposed in API responses.

---

## 2. Authentication, Session Revocation & 2FA (TOTP)

### Credentials & Cookies
* Passwords are salted and hashed (bcrypt) and never logged or serialized.
* Session tokens are signed JWTs (`JWT_SECRET`, minimum 32 characters; installer generates 48 random bytes via `openssl rand -base64 48`) delivered in **`HttpOnly`** cookies to mitigate XSS token theft.
* `COOKIE_SECURE=auto` (default) automatically sets the `Secure` attribute whenever requests arrive over TLS or behind Caddy with `X-Forwarded-Proto: https`.

### Stateful Session Revocation
* Every login creates a persistent `Session` record in PostgreSQL identified by a UUID stored in the JWT `jti` claim, paired with User-Agent, client IP, and last-used timestamps.
* Revoked session IDs are tracked in PostgreSQL and cached in **Redis** for immediate enforcement across requests:
  * **Logout** (`POST /api/auth/logout`) immediately revokes the current session and clears the auth cookie.
  * **Session Management** (`GET /api/auth/sessions`, `DELETE /api/auth/sessions/:id`, `DELETE /api/auth/sessions`) lets users inspect active devices and terminate individual or all other sessions instantly.
  * **Password Change** (`POST /api/auth/change-password`) supports revoking all other active sessions upon credential rotation.

### Two-Factor Authentication (TOTP)
* Standards-compliant **RFC 6238 TOTP** (`POST /api/auth/2fa/setup`, `/verify`, `/disable`) compatible with Authy, 1Password, Bitwarden, Google Authenticator, and hardware-backed authenticator apps.
* Login with 2FA enabled uses a short-lived `challenge_token` flow (`POST /api/auth/login` -> `POST /api/auth/login/2fa`) before issuing a full session cookie.
* One-time **recovery backup codes** are generated on enrollment and stored hashed; disabling 2FA requires both the account password and a valid TOTP/backup code.

### Access Control & Registration Lockdown
* Role-based access control (`admin` / `user`): the first registered account becomes `admin`, with full user quota, account activation/deactivation, and system settings controls under `/api/admin/*`.
* Public signups can be disabled via `DISABLE_REGISTRATION=true` in `.env`, the `0x40-cloud` Management TUI, or the Admin UI.

---

## 3. Rate Limiting & Public Share Protection

* **Rate Limiting**: Authentication endpoints (`/api/auth/login`, `/api/auth/login/2fa`, `/api/auth/register`), public share unlock endpoints, and general API routes enforce rate limits to throttle brute-force, credential stuffing, and enumeration attempts.
* **Protected Public Shares**:
  * High-entropy random share tokens.
  * Optional **password protection**: unlocked via `POST /api/public/share/:token/unlock`, issuing a signed `HttpOnly` cookie scoped to that share (`share_access_<token>`).
  * Optional **expiration timestamps**, **atomic download count limits**, and **preview toggles** (`allow_preview`).
  * Supports sharing single files or folders (recursive ZIP streaming) while never exposing internal storage paths or other user files.
* **Path Traversal Protection**: All virtual paths, folder names, and filenames are validated and sanitized; storage objects use opaque UUID keys (`users/<uid>/<uuid>.enc`).

---

## 4. Transport Security & Container Isolation (Caddy 2 + Docker)

### Caddy 2 Automatic HTTPS & Headers
* Production deployments front all traffic with **Caddy 2.9** (`Caddyfile`).
* Setting `DOMAIN=cloud.example.com` automatically provisions and renews **Let's Encrypt / ZeroSSL** TLS certificates with modern TLS 1.2 / TLS 1.3 ciphers, HTTP/3 (QUIC), automatic HTTP -> HTTPS redirection, and `Strict-Transport-Security` (HSTS) on HTTPS requests.
* Hardened HTTP response headers applied globally:
  * `X-Content-Type-Options: nosniff`
  * `X-Frame-Options: DENY`
  * `Referrer-Policy: strict-origin-when-cross-origin`
  * `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`
  * `Server` header stripped (`-Server`).

### Network & Runtime Hardening
* **Zero Internal Ports Exposed**: In `docker-compose.yml`, PostgreSQL (`0x40-postgres`), Redis (`0x40-redis`), Backend (`0x40-backend`), and Frontend (`0x40-frontend`) communicate exclusively over the isolated `0x40-network` bridge with **no host port bindings**. Only Caddy binds host ports (`80` / `443`).
* **Database & Cache Auth**: PostgreSQL enforces `scram-sha-256` authentication with a mandatory random `DB_PASSWORD`; Redis requires `--requirepass` with a mandatory random `REDIS_PASSWORD` (and uses `REDISCLI_AUTH` in healthchecks to avoid exposing secrets in process lists).
* **No Weak Compose Defaults**: `docker-compose.yml` uses `${VAR:?required}` assertions for `DB_PASSWORD`, `REDIS_PASSWORD`, `JWT_SECRET`, and `ENCRYPTION_KEY`, preventing accidental startup with placeholder credentials.
* **Unprivileged Execution**: Backend runs as non-root UID `1000`; Frontend runs unprivileged Nginx on internal port `8080`.
* **Host File Permissions**: `install.sh` and the Management TUI enforce `chmod 600 .env` and `chmod 700 ./backend/storage` (owner `1000:1000`).

---

## 5. S3-Compatible Object Storage Security

When `STORAGE_BACKEND=s3` is configured (AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud, Selectel, or custom S3):

1. **Encrypted Before Leaving Your Server**: Every file and thumbnail is encrypted with AES-256-GCM envelope encryption by the 0x40 Cloud backend *before* bytes are transmitted to S3. The S3 provider only stores opaque ciphertext under `users/<uid>/<uuid>.enc` keys and never sees plaintext content or original filenames.
2. **Separation of Custody**: Exposure of S3 credentials or a misconfigured bucket alone cannot decrypt stored objects without the Master `ENCRYPTION_KEY` held on the 0x40 Cloud host.
3. **Recommended S3 Hardening**:
   * **Block all public access** on the target bucket.
   * Use an **HTTPS** endpoint URL (`https://...`) for all remote S3 providers.
   * Create a **dedicated least-privilege IAM user/token** scoped strictly to the single target bucket (and optional `S3_PREFIX/*`) with only `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`, and `s3:ListBucket` permissions.
   * Enable bucket versioning or lifecycle rules only if aligned with your retention/deletion policy (remembering that permanent deletes in 0x40 Cloud issue `DeleteObject`).

---

## 6. Operational Hardening Checklist

Before exposing an instance to the public internet:

- [ ] Set a real domain in `.env` (`DOMAIN=cloud.example.com`) so Caddy enables automatic HTTPS and `COOKIE_SECURE=auto` enforces `Secure` cookies.
- [ ] Verify `.env` permissions are `600` (`chmod 600 .env`) and back up `.env` in an encrypted password manager. **Losing `ENCRYPTION_KEY` makes all encrypted files permanently unrecoverable.**
- [ ] Register the first account immediately (it becomes `admin`), enroll **2FA (TOTP)**, save backup codes offline, and set `DISABLE_REGISTRATION=true` if this is a private instance.
- [ ] Configure a host firewall (e.g. `ufw`) allowing only SSH and ports `80`/`443` (TCP + UDP 443 for HTTP/3).
- [ ] Keep Docker images updated (`docker compose pull && docker compose up -d`) and back up both PostgreSQL (`postgres_data`) and your encrypted object storage (`./backend/storage` or S3 bucket).

---

## 7. Supported Versions & Vulnerability Disclosure

| Version | Security Updates |
| --- | --- |
| **v2.x (current)** | Actively supported |
| **v1.x** | End of life — upgrade to v2 |

### Reporting a Vulnerability

**Please do not report security vulnerabilities in public GitHub issues or pull requests.**

Instead, please report suspected vulnerabilities privately using **GitHub Security Advisories**:
1. Navigate to the repository's **Security** tab -> **Advisories** -> **Report a vulnerability** (`https://github.com/Dreamer0iQ/0x40-cloud/security/advisories/new`).
2. Include:
   * A clear description of the vulnerability and potential impact.
   * Step-by-step reproduction instructions, proof-of-concept request/payload, or affected file paths.
   * Your environment details (commit SHA / Docker image tag, storage backend, deployment topology).

### Response Commitments
* **Acknowledgment**: Within **72 hours** of receiving a report.
* **Triage & Assessment**: Within **7 days**, including severity classification and remediation plan.
* **Coordinated Disclosure**: We ask for reasonable time to release a fix and notify operators before public disclosure, and we gladly credit reporters who wish to be acknowledged.
