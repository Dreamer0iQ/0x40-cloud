# Security Policy — 0x40 Cloud v2 (`v2.13.0`)

This document describes the cryptographic architecture (`0X40V2`, `HKDF-SHA256`, encrypted S3 staging chunks, CRIME/BREACH-safe `0X40RMV2` rescue manifests, hybrid `X25519 + ML-KEM-768` RFC 5869 `info`-bound combiner `v2`), honest browser WebAssembly vs. offline CLI threat model, authentication and access controls (Argon2id, TOTP, OIDC `prompt=login&max_age=0` + `auth_time` step-up, ForwardAuth, WebAuthn Passkeys, scoped PATs), hash-chained audit logging and its threat boundary, SSRF-hardened alerts, Content-Security-Policy (CSP), container runtime and network isolation, supply-chain pinning and SLSA build provenance, S3 storage security, and vulnerability disclosure.

---

## 1. Cryptographic Architecture (`0X40V2` & `HKDF-SHA256`)

All files, thumbnails, and shared-storage chunked upload staging chunks stored by 0x40 Cloud v2 — whether on local disk or in S3-compatible object storage — are encrypted at rest using **streaming or per-chunk `AES-256-GCM` authenticated encryption**.

### Master Key, `HKDF-SHA256` Domain Separation & O(1) Key Rotation
* Operators provide a **256-bit (32-byte)** random Master Key via `ENCRYPTION_KEY` in `.env` (or let AIO mode auto-generate one into `/data/.0x40-secrets.env` with mode `0600`), encoded as **64 hexadecimal characters** (`openssl rand -hex 32`) or **base64 of 32 raw bytes**.
* The backend validates `ENCRYPTION_KEY` at startup and refuses to boot if the key is missing, shorter than 256 bits, all zeros, or matches any weak placeholder.
* **Zero-Downtime O(1) Master Key Rotation (`ENCRYPTION_KEY_PREVIOUS`) & Auto-KEK Rotation (`KEKID++`)**: Setting a new `ENCRYPTION_KEY` while placing the previous key in `ENCRYPTION_KEY_PREVIOUS` automatically re-wraps versioned storage KEKs, encrypted TOTP secrets, and encrypted notification secrets on startup, **automatically rotates the active storage KEK (`KEKID++`)** for newly uploaded objects, and preserves historical PAT, backup-code, audit-chain, and Drop-Box receipt (`dropbox-receipt-v2`) HMAC verification keys without re-encrypting or re-uploading stored objects. Standalone KEK epoch rotation via `RotateActiveKEK` (`POST /api/admin/crypto/rotate-kek`) also triggers an **immediate `SyncManifest`** whenever PQ disaster recovery is configured so `_0x40/manifest.enc` immediately captures the new KEK epoch. See [docs/disaster-recovery.md](docs/disaster-recovery.md) for the exact rotation procedure.
* Raw secrets are **never reused directly across unrelated primitives**. `HKDF-SHA256` (RFC 5869, protocol salt `0x40-cloud-v2-hkdf-salt`) derives isolated 256-bit subkeys with explicit domain-separation labels:

#### Subkeys Derived from `ENCRYPTION_KEY`
Defined in `backend/internal/crypto/hkdf.go` and consumed across backend services:

| HKDF Domain Label | Derived Key Purpose |
| --- | --- |
| `file-kek` | Legacy `KEKID = 0` Key-Encrypting-Key used to wrap per-file random 256-bit DEKs in `0X40V2` headers |
| `kek-wrap` | Wraps versioned random 256-bit storage KEKs (`encryption_keys`) in PostgreSQL or SQLite for O(1) Master Key Rotation |
| `upload-chunk-staging-v1` | Encrypts shared-storage chunked upload staging chunks (`> 5 MiB` in S3+Redis mode, under `_0x40/upload-chunks/...`) with per-chunk `AES-256-GCM` AAD-bound to the staging object key **before** writing to S3 — zero plaintext bytes ever touch S3 |
| `totp-secret` | Encrypts user RFC 6238 TOTP 2FA secrets at rest (`AES-256-GCM` + contextual AAD) |
| `backup-pepper` | Secret key for `HMAC-SHA256` hashing of one-time 2FA recovery backup codes |
| `pat-pepper` | Secret key for `HMAC-SHA256` hashing of scoped Personal Access Tokens (`0x40_pat_*`) |
| `audit-chain-v1` | Secret key for `HMAC-SHA256` authentication of the `audit_logs` hash chain |
| `dropbox-receipt-v2` | Signs and verifies cryptographic Drop-Box delivery receipts using **canonical JSON `HMAC-SHA256` framing** (`PurposeDropBoxReceipt` in `backend/internal/crypto/hkdf.go`); historical receipt keys are retained across `ENCRYPTION_KEY` rotations alongside audit, PAT, and backup keys |
| `settings-secret-v1` | Encrypts notification secrets (`notify_webhook_secret`, `notify_telegram_bot_token`) at rest in `system_settings` (`AES-256-GCM` + AAD) |
| `passkey-dummy-id` | Derives deterministic synthetic WebAuthn credential IDs (`HMAC-SHA256`) to prevent Passkey login enumeration |

#### Subkeys Derived from `JWT_SECRET`
Derived via `HKDF-SHA256` (same protocol salt `0x40-cloud-v2-hkdf-salt`) so session-signing material is isolated from cookie/token MACs:

| HKDF Domain Label | Derived Key Purpose |
| --- | --- |
| `oidc-state-v1` | Signs OIDC state cookies (`HMAC-SHA256`) during authorization code + PKCE flows |
| `share-access-v1` | Signs 24h `HttpOnly` path-scoped password-unlock cookies on public share links |
| `dropbox-access-v1` | Signs 24h `HttpOnly` path-scoped password-unlock cookies on Drop-Boxes |
| `dropbox-preenc-v1` | Signs single-use pre-encrypted PQ Drop-Box `upload_token` payloads |
| `dropbox-receipt-v1` | Runtime opt-in legacy verification fallback (default `false`; enable via `DROPBOX_ALLOW_LEGACY_V1_RECEIPTS=true`) covering **both** legacy pipe-delimited Drop-Box receipt formats issued before `v2.10.0`: (1) `v2.7.0–v2.9.0` 12-field pipe-delimited `dropbox-receipt-v2:` receipts and (2) pre-`v2.7` (`v2.6.0–v2.6.3`) 9-field pipe-delimited `dropbox-receipt-v1:` receipts (under the `JWT_SECRET` HKDF subkey or raw `JWT_SECRET`); active signing uses canonical JSON HMAC framing under `dropbox-receipt-v2` derived from `ENCRYPTION_KEY` |

#### Hybrid Post-Quantum KEM Combiner (`v2` RFC 5869 `info`-Bound, with `v1` Decrypt Compatibility)
In `backend/internal/crypto/pqkem.go`, hybrid `X25519 + ML-KEM-768` encapsulation combines both shared secrets (`ikm = ssX25519 || ssMLKEM`) via `HKDF-SHA256`:
* **Active `v2` combiner (`HybridKEMVersionV2 = 2`, RFC 5869 `info`-bound)**: New encapsulations use a fixed constant extract salt (never placing attacker-controlled ciphertexts or public keys in `salt`) and bind the big-endian `uint32` length-prefixed context label and KEM transcript into `HKDF-Expand` **`info`**:
  ```text
  salt = SHA-256("0x40-hybrid-kem-v2-salt")
  info = len32(contextLabel) || contextLabel
      || len32(ephX25519Pub) || ephX25519Pub
      || len32(recipientX25519Pub) || recipientX25519Pub
      || len32(mlkemCiphertext) || mlkemCiphertext
  ```
  where `ephX25519Pub` and `recipientX25519Pub` are 32-byte X25519 public keys, `mlkemCiphertext` is the raw 1,088-byte ML-KEM-768 ciphertext without the 2-byte KEM version prefix, and ML-KEM-768 internally binds `H(ek)` per NIST FIPS 203.
* **Legacy `v1` decrypt backward compatibility (`HybridKEMVersion = 1`)**: Decapsulation across the backend, WASM, and `0x40` CLI retains full read/decrypt support for existing `v1` sealed `.0x40enc` Drop-Box streams and `v1` `_0x40/manifest.enc` envelopes derived with info label `0x40-x25519-mlkem768-v1` and transcript salt `SHA-256("0x40-hybrid-kem-v1:" || contextLabel || ephX25519Pub || recipientX25519Pub || mlkemCiphertext)`.

### Frozen `0X40V2` Object Stream Format
Every encrypted object starts with a frozen, self-describing **`0X40V2` header** followed by authenticated ciphertext chunks:

* **Fixed 128-Byte Base Header**:
  * `magic` (`8 B`, offset `0..8`): `0X40V2\x00\x00`
  * `version` (`2 B`, offset `8..10`): format version (`2`)
  * `chunk_size` (`4 B`, offset `10..14`): payload chunk size (default `65536` / 64 KiB; bounded strictly between `4096` bytes and `16 MiB` across backend, WASM, and `0x40` CLI)
  * `flags` (`2 B`, offset `14..16`): feature bitfield:
    * `bit 0` (`1 << 0` = `FlagE2EE`): payload DEK wrapped to an offline hybrid `X25519 + ML-KEM-768` public key (never unwrapped by server KEKs)
    * `bit 1` (`1 << 1` = `FlagExtHeader`): trailing TLV extension block present
    * `bit 2` (`1 << 2` = `FlagCompressed`): stream compressed with Zstd *before* `AES-256-GCM` encryption (applied automatically and adaptively to compressible MIME types with plaintext sizes in **`[1 KiB, 32 MiB]`** when compressed output shrinks by ≥10%, bounded by a **4-slot non-blocking concurrency cap** with O(1) streaming uncompressed fallback, and skipped for media/archives to preserve O(1) Range seeking). Transparently decompressed by the **backend** and **`0x40` CLI** with bounded Zstd window (`64 MiB`) and expansion safeguards (`100×` ratio, `128 MiB` floor, `4 GiB` ceiling). **In-memory browser WASM (`DecryptPQBytes` / `DecryptZKBytes`) intentionally rejects `FlagCompressed` fail-closed** (and the server rejects `FlagCompressed` on client pre-encrypted PQ Drop-Box and `#key=` ZK uploads) to prevent browser decompression bombs.
    * Unknown flag bits are rejected fail-closed.
  * `header_nonce` (`12 B`, offset `16..28`): random 96-bit nonce for DEK wrapping
  * `wrapped_dek` (`48 B`, offset `28..76`): 32-byte random per-file DEK encrypted with `AES-256-GCM` + 16-byte tag
  * `base_nonce` (`12 B`, offset `76..88`): random 96-bit base nonce combined deterministically with chunk sequence index
  * `plaintext_size` (`8 B`, offset `88..96`): exact pre-encryption stream length (prevents silent truncation or trailing-data injection)
  * `kek_id` (`4 B`, offset `96..100`): `uint32` key-rotation identifier binding the object to the KEK epoch that wrapped its DEK
  * `ext_header_len` (`4 B`, offset `100..104`): `uint32` length of an optional trailing **TLV (`Type || Length || Value`) extension block** (`0` bytes for standard files, capped at 64 KiB; carries `0x0001` `X25519 + ML-KEM-768` KEM ciphertext and `0x0002` recipient fingerprint for offline-key PQ Drop-Boxes)
  * `reserved` (`24 B`, offset `104..128`): zero-padded reserved bytes
* **Full-Header AAD**:
  * When wrapping the per-file DEK, **all unencrypted header metadata fields** (`version`, `chunk_size`, `flags`, `base_nonce`, `plaintext_size`, `kek_id`, `ext_header_len`, and SHA-256 of any TLV extension bytes) together with the opaque object storage key (`users/<uid>/<uuid>.enc`) are bound into the `AES-256-GCM` Additional Authenticated Data (AAD).
  * Any bit-flip, version downgrade, `kek_id` swap, flag tampering, extension tampering, or cross-object header transplant fails tag verification before the DEK is released.

### Chunked `AES-256-GCM`, Authenticated Range Decryption & Streaming Trade-Off
* Payload streams are partitioned into fixed **64 KiB chunks** (`DefaultChunkSize = 64 * 1024`), each encrypted with the file's unique DEK and a chunk-specific nonce derived from `base_nonce` + chunk index, producing a **16-byte GCM authentication tag** per chunk.
* Per-chunk AAD cryptographically binds the format version, object storage key, chunk index, and final-chunk flag — preventing reordering, duplication, truncation, splicing, or cross-file chunk substitution.
* **Streaming AEAD Unverified-Tail Trade-Off**: To serve multi-gigabyte downloads and `HTTP 206` streams in constant memory, each 64 KiB chunk is authenticated by its own GCM tag and written to the response stream before subsequent chunks are read. If ciphertext corruption or truncation occurs in a *later* chunk, earlier authenticated chunks have already been transmitted before the stream aborts with an authentication or EOF error. Clients requiring whole-file integrity before processing downloaded data should verify the full-file SHA-256 digest (`0x40 get`, `0x40 decrypt`, and `0x40 rescue` verify full-file SHA-256 before moving files into their final paths).
* **Authenticated `HTTP 206 Partial Content` Streaming**: Seeking video/audio or serving range requests parses and authenticates the `0X40V2` header (accelerated via an in-memory 128 B header LRU cache), selects the matching `kek_id` from the live `KeyRing` in O(1), unwraps the DEK, fetches only the required ciphertext chunks from disk or S3 (`GetRange`), verifies every chunk's GCM tag, and streams only the requested bytes in constant memory.
* **Plaintext Integrity & Hidden Storage Keys**: A streaming SHA-256 digest of plaintext is computed during server-encrypted uploads and stored in metadata (for client pre-encrypted PQ Drop-Box uploads where the server never observes plaintext, the submitted plaintext digest is explicitly tracked with non-blocking `client_asserted` hash verification status). `ObjectKey` (except where required for client-side E2EE decryption), `ThumbnailKey`, password hashes, wrapped KEKs, and backup-code digests are excluded from unauthorized API responses.

---

## 2. Post-Quantum Cryptography & Honest Browser WASM Threat Model

0x40 Cloud uses Go `1.26.12` standard library cryptographic primitives (`crypto/mlkem`, `crypto/ecdh`, `crypto/hkdf`) across the backend, `0x40` CLI, and source-built browser WebAssembly module (`0x40-crypto.wasm`):

| Protection Layer | Algorithm / Primitive | Scope & Practical Guarantee |
| --- | --- | --- |
| **In Transit (Client ↔ Reverse Proxy)** | TLS 1.3 (terminated by Caddy `caddy:2.9-alpine` or the operator's external reverse proxy) | Hybrid post-quantum key exchange (`X25519MLKEM768`) depends on the terminating proxy's TLS/Go runtime (enabled by default in Caddy built with Go 1.24+; custom Nginx/Traefik setups depend on their OpenSSL/Go TLS configuration). |
| **At Rest (Symmetric Data)** | `AES-256-GCM` (256-bit DEKs) + `HKDF-SHA256` | 256-bit symmetric keys retain ~128-bit effective strength against Grover's search algorithm. Shared-storage S3 staging chunks use per-chunk `AES-256-GCM` under `upload-chunk-staging-v1`. |
| **Disaster Recovery Manifest (`_0x40/manifest.enc`)** | Hybrid `X25519 + ML-KEM-768` (RFC 5869 `info`-bound `v2` combiner) + `AES-256-GCM` (`0X40PQEN`) wrapping CRIME/BREACH-safe `0X40RMV2` | Seals an **uncompressed KEK header** + **gzipped catalog metadata** (built via paginated DB reads with safe trashed version paths) under an offline public key (`0x40_pqpub_...`). `0x40 rescue` recovers all files from raw S3 (`s3:GetObject`-only) or local storage without PostgreSQL/SQLite or a running server (backward compatible with legacy `v1` manifests and `v1` PQ combiner). |
| **Offline-Key PQ Drop-Boxes** | `0X40V2` `FlagE2EE \| FlagExtHeader` + TLV `X25519 + ML-KEM-768` (`v2` combiner, `v1` decrypt compatible) | Uploads are encapsulated to the owner's offline hybrid public key; the private key (`0x40_pqsec_...`) is never stored on the server, and client-encrypted plaintext digests use non-blocking `client_asserted` hash verification. |
| **Browser WASM E2EE & Direct Local-File `#key=` Shares (`0x40-crypto.wasm`)** | Source-built Go WASM in a bundled Vite module Web Worker + build-time SHA-384 SRI | Runs client-side encryption/decryption off the UI thread (`≤ 100 MiB`); direct local-file `#key=` Zero-Knowledge share uploads encrypt local files in-browser before upload so plaintext and `#key=` fragments never reach the server, logs, or object storage. |

### Honest Threat Model: Browser WASM, `100 MiB` Cap & Offline `0x40` CLI
* **Standard server-managed files** use server-held symmetric KEKs to enable web previews, thumbnails, Spotlight search, and WebDAV, protecting against stolen disks, misconfigured or leaked S3 buckets, and passive storage exposure.
* **Direct Local-File `#key=` Zero-Knowledge Share Uploads**: True browser-side Zero-Knowledge sharing encrypts a **local file chosen directly from the sender's device** inside `0x40-crypto.wasm` before uploading ciphertext to `POST /api/shares/zk`, keeping the decryption key strictly in the URL `#key=` fragment (which browsers never send in HTTP requests). Because plaintext never leaves the client unencrypted, the server cannot decrypt `#key=` share blobs; conversely, re-sharing an already server-stored file would not conceal plaintext from a server that previously held it, so `#key=` ZK shares are scoped honestly to direct local-file browser encryption.
* **Browser WebAssembly SRI, Bundled Module Worker & Secure Context Dependency**:
  * The crypto worker is a **bundled, content-hashed Vite module Web Worker** (there is no separate unverified `public/wasm-worker.js`), and Go's `wasm_exec.js` runtime is bundled directly into the worker chunk — eliminating runtime `importScripts` TOCTOU.
  * Production Vite builds **fail closed** if the required WASM artifacts are absent, and embed the build-time SHA-384 Subresource Integrity (SRI) digest for `0x40-crypto.wasm`.
  * Inside the bundled module worker, `0x40-crypto.wasm` is fetched once into an `ArrayBuffer`, verified atomically against its build-time SHA-384 digest, and passed directly to `WebAssembly.instantiate` (eliminating TOCTOU between verification and instantiation). If a Worker cannot be created, main-thread loading preserves SHA-384 SRI checks and never bypasses `SRI_MISMATCH`.
  * Both `Dockerfile.aio` and `frontend/vite-project/Dockerfile` compile `0x40-crypto.wasm` reproducibly (`-trimpath -buildvcs=false -ldflags="-w -s -buildid="`) directly from Go source, and CI verifies both committed `0x40-crypto.wasm` and `wasm_exec.js` byte-for-byte (`cmp -s`) against Go `1.26.12`.
  * **Non-HTTPS degradation**: Browsers only expose `crypto.subtle.digest` in Secure Contexts (HTTPS or `localhost`). Over `https:`, a missing `crypto.subtle` fails closed with `SRI_MISMATCH`; over plain non-loopback HTTP, client-side SHA-384 digest verification degrades and cannot be enforced. Always deploy production instances behind HTTPS.
* **`100 MiB` Browser WASM Cap & Explicit PQ Drop-Box Consent Gate**:
  * Browser WASM handles client-side PQ Drop-Box sealing, direct local-file `#key=` Zero-Knowledge share creation, and in-browser decryption (`.0x40enc` files in `PQDecryptModal` and `#key=` shares in `DownloadPage`) up to **`100 MiB`** in memory to keep browser tab RAM bounded.
  * For offline-key PQ Drop-Box files **`> 100 MiB`**, the browser **never silently falls back** — it prompts for explicit sender confirmation before falling back to server-side PQ encapsulation over TLS. When confirmed, the server streams plaintext over TLS and encapsulates directly to the recipient's offline `0x40_pqpub_...` key (it cannot decrypt the persisted object afterward, though plaintext transiently passes through server memory during the upload).
  * The `0x40` CLI provides offline PQ `keygen`, `get --pq-key`, `decrypt`, and `rescue` (plus streaming server-encrypted `put`/`sync`/`bisync` with no browser RAM cap); it does not perform client-side PQ E2EE uploads.
* **Limitation of Browser-Delivered Cryptography**: Because browsers download HTML, JS, and `.wasm` assets from the server on every visit, a live attacker with **full root compromise of the VPS** could tamper with served frontend code (including embedded SRI digests) to capture keys pasted into the browser. **Full compromised-VPS resistance for key management and decryption requires using the offline `0x40` CLI (`0x40 keygen`, `0x40 decrypt`, `0x40 get --pq-key`, `0x40 rescue`) on a trusted local machine** so private keys (`0x40_pqsec_...`) never enter a server-served origin.

---

## 3. Authentication, SSO, Passkeys, 2FA & Audit Logging

### Credentials, Argon2id, Registration Lock & Cookies
* **Fail-Closed Registration Default (`DISABLE_REGISTRATION=true`)**: Public self-registration defaults to **disabled** across backend config, Docker Compose, AIO, and `.env.example`. Initial instance setup uses the First-Run Setup Wizard (`/api/setup/init`), which acquires a database-level atomic lock/transaction to create the first `admin` account and permanently locks with `409 Conflict` once completed.
* Passwords (user accounts, password-protected share links, and Drop-Boxes) are hashed with memory-hard **Argon2id** (RFC 9106 / OWASP profile: `m=65536` / 64 MiB, `t=3`, `p=1`, 128-bit random salt, 256-bit key, bounded concurrency semaphore to prevent OOM DoS) and verified via `subtle.ConstantTimeCompare`. Legacy `bcrypt` hashes remain verifiable and transparently upgrade to Argon2id on next login.
* **Login Timing-Oracle Defense & Per-Account Throttling**: Over-length passwords (`> 1024` bytes) are rejected uniformly before database lookup, and unknown-account login attempts execute a dummy **Argon2id** verification so response timing does not leak account existence. In addition to IP-based rate limiting, `POST /api/auth/login` enforces **per-account login throttling (`10` failed attempts / `15m`)** to defend against distributed credential-stuffing attacks.
* Session tokens are signed JWTs (`JWT_SECRET`, minimum 32 characters; `install.sh` generates 48 random bytes) stored in **`HttpOnly`**, `SameSite` cookies. `COOKIE_SECURE=auto` (default) sets `Secure` whenever TLS or `X-Forwarded-Proto: https` is detected.

### OIDC / SSO, Fail-Closed ForwardAuth & WebAuthn Passkeys
* **OIDC / SSO (`/api/auth/oidc/*`)**: Pure-Go OIDC discovery with mandatory **PKCE (`S256`)**, state/nonce validation (with `oidc_state` cookies `HttpOnly`, `SameSite`, and path-scoped strictly to `/api/auth/oidc`), `azp` (Authorized Party) validation when present, and **JWKS (`RS256/384/512` with RSA ≥ 2048 bits, and `ES256/384/512`)** signature verification (compatible with Pocket ID, Authentik, Authelia, Keycloak, Zitadel, Google). `OIDC_CLIENT_SECRET` is recommended for confidential clients and optional for PKCE public clients (`S256` is always enforced).
  * **OIDC Step-Up (`prompt=login&max_age=0` + mandatory `auth_time`)**: Step-up re-authentication for passwordless OIDC accounts requests **`prompt=login&max_age=0`** from the IdP and **strictly requires** a fresh **`auth_time`** claim (≤ 10 minutes old) in the returned ID token before recording **`StepUpVerifiedAt`** on the session (failing closed if `auth_time` is omitted or stale), ensuring stale IdP cookies cannot silently satisfy step-up.
  * `OIDC_AUTO_REGISTER` defaults to **`false`** (fail-closed).
  * `OIDC_AUTO_LINK_BY_EMAIL` defaults to **`false`** (fail-closed) so an IdP login will not silently bind to an existing local account by email unless explicitly opted in. Even when enabled, email auto-linking requires `email_verified: true` and is unconditionally blocked for **admin**, **TOTP-enabled**, **Passkey-protected**, or **inactive** accounts.
* **Fail-Closed ForwardAuth (`POST /api/auth/forward-login`)**: Disabled unless both `TRUSTED_PROXY_AUTH_HEADER` and `TRUSTED_PROXY_CIDRS` are configured. Verifies the direct TCP `RemoteAddr` (never `X-Forwarded-For`) against `TRUSTED_PROXY_CIDRS` (rejecting wildcard `0.0.0.0/0` / `::/0`; configure the exact proxy `/32`), rejects duplicate identity headers, blocks email-header fallback onto admin accounts, and gates auto-provisioning via `TRUSTED_PROXY_AUTO_REGISTER` (`false` default). Because header-only ForwardAuth provides no cryptographic `auth_time` proof, `StepUpVerifiedAt` is stamped **only during initial 10-minute account onboarding** (when no active or recently revoked session exists); repeated `POST /api/auth/forward-login` calls, logout+re-login loops, and logins on accounts older than 10 minutes leave `StepUpVerifiedAt` unset (fail closed). ForwardAuth users who need recurring privileged step-up should set a local password in **Settings → Profile & Password** (plus optional TOTP 2FA) or use OIDC with `auth_time`.
* **FIDO2 / WebAuthn Passkeys**: Hardware security keys and platform authenticators enforce per-ceremony **User Verification (`UV=1`)** to require biometric/PIN confirmation alongside physical possession, bind ceremony cookies (`passkey_reg_ceremony`, `passkey_login_ceremony`) strictly to `/api/auth/passkeys`, return deterministic `passkey-dummy-id` responses to prevent account enumeration, and require step-up re-authentication on registration and revocation (`POST /api/auth/passkeys/register/begin`, `POST /api/auth/passkeys/:id/revoke`, and JSON-body `DELETE /api/auth/passkeys/:id` — no plaintext password headers). See [docs/sso-oidc-passkeys.md](docs/sso-oidc-passkeys.md) for IdP, proxy, and passwordless SSO step-up configuration.

### CSRF Protection (`Sec-Fetch-Site` Guard), CORS & Scoped PAT Enforcement
* All cookie-authenticated state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) are protected by a **`Sec-Fetch-Site` CSRF guard** rejecting `cross-site` browser requests (with `Referer` fallback when absent), layered with strict `CORS` allow-listing (`ALLOWED_ORIGINS`) and `SameSite` cookies.
* Cookie-less Bearer PATs (`0x40_pat_*`) and `/dav/*` WebDAV Basic Auth endpoints strictly enforce least-privilege granular scopes: **`files:read`** for file/folder reads, listings, downloads, and thumbnails; **`files:write`** (which implies `files:read`) for uploads, mutations, versions, and deletes; **`files:read` + `shares:write`** for creating and listing file/folder public shares (`POST /api/files/:id/share`, `POST /api/files/folder/share`, `GET /api/shares`); **`files:write` + `shares:write`** for `#key=` ZK shares and creating/listing/toggling Drop-Boxes (`POST /api/shares/zk`, `POST /api/dropboxes`, `GET /api/dropboxes`, `PATCH /api/dropboxes/:token/toggle`); **`shares:write`** for revoking known share/Drop-Box tokens (`DELETE`); and **`dav:read`** / **`dav:write`** for `/dav/*`. PATs are unconditionally blocked from session-only endpoints (admin, 2FA, Passkeys, password changes, sessions, and token management).

### Stateful Session Revocation, Two-Factor Authentication (TOTP) & Step-Up Re-Authentication
* Every login persists a `Session` record keyed by the JWT `jti` UUID alongside client IP, User-Agent, and last-seen metadata. Revocations are enforced immediately via Redis (multi-container) or in-memory cache (AIO) + database persistence.
* **RFC 6238 TOTP** secrets are encrypted at rest with `HKDF-SHA256` (`totp-secret`) + contextual AAD, protected by per-step replay tracking, and paired with `HMAC-SHA256` (`backup-pepper`) atomically consumed one-time recovery codes.
* **Mandatory Step-Up Re-Authentication, Rate Limiting & Unified `twoFAUserScope` Lockouts**:
  * **Protected endpoints**:
    * **Account security mutations** (all guarded by `authLimiter` at 15 req/min and sharing the unified `twoFAUserScope` per-user failure lockout alongside `POST /api/auth/2fa/verify` and `POST /api/auth/login/2fa`): `POST /api/auth/2fa/setup`, `POST /api/auth/2fa/disable` (accepts `{ password, code }` or `{ current_password, totp_code }`, omitting password for `has_local_password=false`), `POST /api/auth/change-password` (including setting a first local password for `has_local_password=false`), `POST /api/auth/passkeys/register/begin`, `POST /api/auth/passkeys/:id/revoke` (and `DELETE /api/auth/passkeys/:id` via JSON body — no plaintext password headers), and `POST /api/auth/tokens`.
    * **High-privilege admin & crypto-admin control-plane actions**: **ALL** mutating/action `/api/admin/*` routes — including `PUT /api/admin/crypto/pq-recovery/public-key`, `POST /api/admin/crypto/manifest/sync`, `POST /api/admin/crypto/rotate-kek`, `POST /api/admin/maintenance/janitor` (**regardless of `dry_run`**), `PATCH/DELETE /api/admin/users/:id`, `POST /api/admin/users/:id/delete`, `PATCH /api/admin/settings`, and `POST /api/admin/notifications/test` — are guarded by `authLimiter` (15 req/min). All step-up-protected admin routes share the unified **`twoFAUserScope`** per-user failure lockout alongside account security mutations (only step-up verification is bypassed for read-only `POST /api/admin/maintenance/janitor` with `dry_run: true`, while `authLimiter` still applies).
  * **Local-password accounts (`has_local_password=true`)**: require `current_password` (or `password` on `POST /api/auth/2fa/disable`) in the JSON request body **plus** a live TOTP or recovery backup code whenever 2FA is enabled on the account. Password changes revoke other interactive sessions and PATs by default.
  * **Passwordless OIDC / ForwardAuth auto-provisioned accounts (`has_local_password=false`)**: work **end-to-end across both API and Web UI** (`Settings → Security & 2FA`, `Settings → API & WebDAV`, `Settings → Profile & Password`, and `Admin` tabs). Instead of a local password (omitted on `POST /api/auth/2fa/disable` and all other step-up flows), step-up requires a fresh **`StepUpVerifiedAt`** timestamp within the last 10 minutes — established via OIDC `prompt=login&max_age=0` + mandatory fresh `auth_time` validation for OIDC accounts (or initial 10-minute account onboarding only for header-only ForwardAuth accounts; recurring ForwardAuth step-up requires setting a local password or using OIDC) — **plus** a live TOTP or recovery backup code when 2FA is enabled. This allows OIDC users to enable and disable 2FA, set a first local password, enroll and revoke Passkeys (including after domain/RP ID changes), mint CLI/WebDAV PATs, and perform admin/crypto control-plane actions cleanly without setting a local password first.

### Hash-Chained Audit Log & Threat Boundary
* Security-relevant events (logins, 2FA/Passkey changes, key rotations, shares, Drop-Boxes, PQ key/manifest actions, settings changes, and admin mutations) are recorded in `audit_logs` with canonical-JSON `HMAC-SHA256` chaining (`audit-chain-v1`), preserving historical chain keys across `ENCRYPTION_KEY` rotations and recording the authenticated administrator's **real `actor_id`** across all crypto admin actions (`RotateKEK`, `SetPQRecoveryPublicKey`, `SyncManifest`, `RunJanitor`).
* Administrators can inspect and verify the chain via `GET /api/admin/audit` and `GET /api/admin/audit/verify`. Verification streams rows inside a **`REPEATABLE READ`** read-only transaction so concurrent appends cannot cause phantom gaps across batches, and fails closed (`valid: false`) if `audit_logs` is empty on an already-initialized instance (detecting full-table `DELETE`/`TRUNCATE` tampering).
* **Honest Threat Boundary (including Suffix Truncation)**: Immutability is enforced at the **application and HMAC layer** (not via PostgreSQL role-level `REVOKE UPDATE, DELETE` or WORM external log storage). `VerifyChain()` catches **full-table truncation** on initialized instances as well as **interior and head row deletions, modifications, or reordering** by an attacker who lacks `ENCRYPTION_KEY`. However, **deleting only the newest suffix (`K+1..N`)** leaves rows `1..K` internally self-consistent and cannot be detected from the database alone — preventing or detecting suffix truncation requires **off-host `head_hash` anchoring** or a database role without `DELETE`/`TRUNCATE` privileges. Likewise, an attacker who obtains **both** `ENCRYPTION_KEY` (or root/code execution on the backend host) **and** direct database write privileges could recompute and forge a replacement chain. For tamper-proof compliance retention against full-host compromise, forward audit events or periodic `head_hash` anchors off-host.

---

## 4. Rate Limiting, Public Shares, SSRF-Hardened Alerts & Metrics

* **Rate Limiting, IPv6 `/64` Aggregation & Per-Account Login Throttling**: Auth endpoints (including `POST /api/auth/login`, `POST /api/auth/2fa/setup`, `POST /api/auth/2fa/verify`, `POST /api/auth/2fa/disable`, `POST /api/auth/change-password`, `POST /api/auth/passkeys/register/begin`, `POST /api/auth/passkeys/:id/revoke`, `DELETE /api/auth/passkeys/:id`, and `POST /api/auth/tokens`) as well as **ALL mutating/action `/api/admin/*` routes** — including `POST /api/admin/maintenance/janitor` **regardless of `dry_run`** and `POST /api/admin/notifications/test` — are guarded by `authLimiter` (15 req/min), and all step-up-protected admin routes share the unified `twoFAUserScope` per-user lockout (only step-up verification is bypassed for `dry_run: true`). WebDAV auth/operations, OpenGraph crawler routes, public share/Drop-Box unlocks, and general API routes enforce per-IP/per-key rate limits (failing closed to a bounded in-memory limiter if Redis is unavailable). IPv6 client addresses are aggregated to their **`/64` prefix** across **API/auth (`RateLimitMiddleware`), WebDAV auth, and OpenGraph crawler rate limiters** so rotating host bits within an IPv6 allocation cannot evade rate limits, layered with **per-account login throttling (`10` failures / `15m`)** on `POST /api/auth/login`. Chunked uploads use a dedicated high-throughput limiter so multi-gigabyte uploads remain reliable.
* **Trusted Proxy IP Extraction (`GIN_TRUSTED_PROXIES`)**: Separate from ForwardAuth (`TRUSTED_PROXY_CIDRS`). AIO defaults to loopback (`127.0.0.1/8,::1/128`) so arbitrary LAN/bridge callers cannot spoof `X-Forwarded-For`; multi-container `docker-compose.yml` trusts Docker bridge ranges so Caddy preserves real client IPs.
* **Protected Public Shares, Drop-Boxes & Strict Pre-Expiry Redis Lease Fencing**: High-entropy random tokens, optional Argon2id password locks (signed 24h `HttpOnly` unlock cookies path-scoped strictly to their public share/Drop-Box API routes rather than `/`), expiration timestamps, atomic download/file/byte limits, and automatic revocation of folder shares on folder deletion. **Burn-After-Read** shares execute an **atomic single-transaction consume+delete** before byte 1 with **post-stream ZK blob deletion**, **fail closed before byte 1 on database errors**, use **strict pre-expiry `deadlineTimer` Redis lease fencing** (canceling active work or streams before lease expiry or upon fencing loss — enforced consistently across **Burn-After-Read, Janitor, upload completion, and manifest sync**), and **fail closed (`503 Service Unavailable`)** on Redis outages. Drop-Boxes enforce **`4096`-byte minimum billing** per upload, a safe default **`MaxFiles=1000`**, non-blocking **`client_asserted`** hash verification for client-encrypted PQ uploads, and **canonical JSON HMAC-SHA256 delivery receipts (`dropbox-receipt-v2`)**; verifying legacy pipe-delimited receipts issued before `v2.10.0` — **both** **`v2.7.0–v2.9.0` 12-field pipe-delimited `dropbox-receipt-v2:`** receipts and **pre-`v2.7` (`v2.6.0–v2.6.3`) 9-field pipe-delimited `dropbox-receipt-v1:`** receipts — is disabled by default (`false`) and requires explicit runtime opt-in via `DROPBOX_ALLOW_LEGACY_V1_RECEIPTS=true`. Dynamic OpenGraph meta tag injection operates across both AIO and multi-container Caddy deployments (`Caddyfile` routes recognized link-preview crawlers on `/share/*` and `/drop/*` to `backend:8080`), validating `og:url` against `ALLOWED_ORIGINS` and withholding locked share filenames and sender notes.
* **SSRF-Hardened Async Alerts**: Webhook (`X-0x40-Signature` HMAC-SHA256), ntfy, and Telegram notifications encrypt stored secrets at rest (`settings-secret-v1`) and validate destination URLs and resolved IP addresses at dial time (blocking loopback, RFC1918 private, link-local, NAT64, 6to4, Teredo, multicast, and cloud metadata IPs to defend against DNS rebinding).
* **Observability (`/readyz` & `/metrics`)**: When `METRICS_TOKEN` is set, `Authorization: Bearer <METRICS_TOKEN>` is strictly required *even from loopback or RFC1918 addresses*; when `METRICS_TOKEN` is unset, `/metrics` restricts access to loopback and RFC1918 peer addresses. `Caddyfile` keeps `/metrics` internal-only by default.
* **Upload Limits, Atomic GC & Path Traversal Protection**: `MAX_UPLOAD_SIZE` is clamped so values `<= 0` fall back safely to the default **`5 GiB`** (`5368709120`). All upload handlers invoke **`MultipartForm.RemoveAll()` immediately** upon completion/error to keep upload scratch clean. Background orphan garbage collection executes `FindExistingReferencedKeys` inside an atomic **`REPEATABLE READ` + `UNION ALL`** snapshot across `files`, `file_versions`, and `shared_files` to prevent version-restore deletion races. Virtual paths, folder names, and filenames are validated and sanitized, startup migrations perform upgrade-safe legacy duplicate path deduplication before enforcing path uniqueness, and local storage uses `os.OpenRoot` confinement with opaque UUID keys (`users/<uid>/<uuid>.enc`).

---

## 5. Transport Security, Exact CSP, Container Hardening & Supply Chain

### Reverse Proxy HTTPS & Exact SPA CSP
* Multi-container deployments front all traffic with **Caddy 2.9** (`Caddyfile`), providing automatic Let's Encrypt/ZeroSSL HTTPS (TLS 1.3, HTTP/3 QUIC, HSTS) when `DOMAIN` is set. Single-container AIO binds to `127.0.0.1:8080` for deployment behind an external TLS reverse proxy — see [docs/reverse-proxy.md](docs/reverse-proxy.md).
* `Caddyfile` (multi-container), `frontend/vite-project/nginx.conf` (standalone frontend container), and `backend/internal/spa/spa.go` (AIO embedded SPA) enforce the exact hardened **Content-Security-Policy (CSP)** with **zero `'unsafe-inline'` or `blob:` in `script-src`** and **`frame-src 'self'`** (removing unneeded `blob:`):
  ```text
  default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; connect-src 'self' blob:; worker-src 'self' blob:; object-src 'none'; frame-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'
  ```
* Additional security headers enforced globally: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`, and `-Server`.

### Multi-Container Compose & Single-Container SQLite WAL AIO Hardening
* **Immutable Container Application Layer (`Dockerfile.aio`, `backend/Dockerfile`)**: `/app`, server binaries (`/app/0x40-server`, `/app/server`, `/app/0x40-migrate`), and entrypoint scripts remain owned strictly by `root:root` (`0755` for directories/scripts, `0555` for binaries). Only writable data paths (`/data` in AIO; `/app/storage` and `/tmp/0x40-uploads` in multi-container) are owned by `appuser` (`0700`). Run `0x40-migrate` unprivileged with `--user 1000:1000`.
* **Read-Only Root Filesystems, `tmpfs`, `TMPDIR` Routing, Resource Caps & `internal` Network Isolation**:
  * Every service runs with `read_only: true`, explicit bounded `tmpfs` scratch mounts, `pids_limit` fork-bomb caps (`128`–`512`), `security_opt: ["no-new-privileges:true"]`, and configurable `mem_limit` bounds (`POSTGRES_MEM_LIMIT`, `REDIS_MEM_LIMIT`, `BACKEND_MEM_LIMIT`, `FRONTEND_MEM_LIMIT`, `CADDY_MEM_LIMIT`, `AIO_MEM_LIMIT`).
  * Both `backend/entrypoint.sh` and `backend/entrypoint-aio.sh` route `TMPDIR` into `TEMP_UPLOAD_DIR` (mode `0700` under the dedicated upload scratch volume/directory) so Go stdlib temporary files and multipart/WebDAV spools do not exhaust the bounded `64 MiB` `/tmp` `tmpfs`. All upload handlers clean up multipart spill files immediately via `MultipartForm.RemoveAll()`, complemented by startup and periodic background Janitor sweeps of orphaned `multipart-*` files, abandoned chunked-upload sessions, and `dav-upload-*` directories.
  * **Multi-Container (`docker-compose.yml`)**:
    * **Two-Tier Network Isolation (`0x40-edge` & `0x40-internal`)**: `postgres` and `redis` live strictly on the `0x40-internal` (`internal: true`) Docker bridge network with zero published host ports and zero outbound internet routing; `caddy` and `frontend` sit on `0x40-edge` with no direct path to the database or Redis; `backend` bridges both networks, and only Caddy binds host ports `80`/`443`. All services enforce `cap_drop: [ALL]` (with minimal explicit `cap_add` where required) and bounded `json-file` log rotation (`10m` × 3).
    * **Database & Cache Auth & Eviction Policy**: PostgreSQL 16 uses `scram-sha-256` with configurable pool bounds (`DB_MAX_OPEN_CONNS=25`, `DB_MAX_IDLE_CONNS=10`, forwarded in `docker-compose.yml`). Redis 7 writes its password to a mode `0600` temp config file (never in CLI `--requirepass` argv), authenticates healthchecks via `REDISCLI_AUTH`, and runs with **`maxmemory-policy noeviction`** (`REDIS_MAXMEMORY=256mb` default) so memory pressure never evicts live upload/WebDAV/burn locks, TOTP replay guards, or lockout counters.
    * **Mandatory Secrets & Privilege Drop**: `${VAR:?required}` assertions guard `DB_PASSWORD`, `REDIS_PASSWORD`, `JWT_SECRET`, and `ENCRYPTION_KEY`. `backend/entrypoint.sh` validates canonical non-zero `PUID`/`PGID` in `[1, 2147483647]`, refuses symlinks (`[ ! -L ]` + `chown -Rh`), drops root via `su-exec` with fail-closed `id -u != 0 && id -g != 0` verification, and sets `umask 077` before `exec`.
  * **Single-Container All-in-One (`Dockerfile.aio`, `docker-compose.aio.yml`)**:
    * Binds to loopback by default (`${BIND_ADDR:-127.0.0.1}:${PORT:-8080}:8080`) with pure-Go SQLite WAL supporting **concurrent readers on modern `modernc.org/sqlite`** (`PRAGMA journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`), in-memory cache, and embedded SPA.
    * `backend/entrypoint-aio.sh` initializes `/data` ownership for canonical non-zero `PUID:PGID` (`[1, 2147483647]`), immediately re-execs via `su-exec` before touching secrets, enforces `umask 077` (`0700` on `/data`, `0600` on `/data/0x40.db*` and `/data/.0x40-secrets.env`), reads `/data/.0x40-secrets.env` strictly as validated key-value data (never shell `source`/`.`), and never persists externally supplied `ENCRYPTION_KEY`/`JWT_SECRET` environment variables to disk.
* **Host Installer (`install.sh`) & Management TUI**: Rejects symlink `.env`/storage paths, writes `.env` atomically (`mktemp` + `umask 077` + `chmod 600` + `mv`, escaping `$` as `$$` for Compose), validates `DOMAIN` (RFC 1123), avoids printing secret prefixes/suffixes, safely escapes install paths via `printf '%q'`, supports `--offline` to skip outbound IP lookup, surfaces a `system_settings` precedence notice in the `0x40-cloud` TUI, and defaults to pinned release tags and `DISABLE_REGISTRATION=true`.

### Supply-Chain Pinning & SLSA Build Provenance
* **Immutable GitHub Actions SHAs**: Every `uses:` step in `.github/workflows/ci.yml`, `docker-publish.yml`, and `release.yml` is pinned to a 40-character commit SHA with `persist-credentials: false`, locking Go jobs to exact `1.26.12` (`check-latest: false`) with byte-for-byte verification (`cmp -s`) of both `0x40-crypto.wasm` and `wasm_exec.js`.
* **Pinned Multi-Arch Container Digests**: Every `FROM` directive in `Dockerfile.aio`, `backend/Dockerfile`, `frontend/vite-project/Dockerfile`, and `management/Dockerfile`, plus `postgres`, `redis`, and `caddy` in `docker-compose.yml`, is pinned to a verified multi-arch OCI index `@sha256:` digest.
* **SLSA Build Provenance Attestations (Binaries & Container Images)**: Tagged releases (`release.yml`) emit signed SLSA Build Provenance attestations (`actions/attest-build-provenance`) for **both**:
  1. Cross-compiled release binaries (`0x40-*`, `0x40-migrate-*`, `0x40-cloud-management-*`) and `SHA256SUMS.txt`.
  2. Multi-arch GHCR container images (`ghcr.io/dreamer0iq/0x40-cloud/{backend,frontend,management,aio}`).
  Verify locally with `gh attestation verify <binary-or-oci-uri> --owner Dreamer0iQ`.

---

## 6. S3-Compatible Object Storage Security

When `STORAGE_BACKEND=s3` is configured (AWS S3, Cloudflare R2, MinIO, Backblaze B2, Yandex Cloud, Selectel, Ceph, or custom S3):

1. **Zero Plaintext Bytes Ever Touch S3 (Finalized Objects & Shared-Storage Staging Chunks)**:
   * Every finalized file and thumbnail is encrypted with `0X40V2` `AES-256-GCM` envelope encryption *before* bytes leave 0x40 Cloud (`users/<uid>/<uuid>.enc`, `thumbs/...`).
   * **Encrypted S3 Staging Chunks**: Shared-storage chunked uploads (`> 5 MiB` in S3+Redis mode, staged under `_0x40/upload-chunks/...`) are encrypted with **per-chunk `AES-256-GCM` under dedicated HKDF subkey `upload-chunk-staging-v1` (AAD-bound to the staging object key)** *before* hitting S3 — **zero plaintext bytes ever touch S3** at any stage of the upload lifecycle.
   * The S3 provider only stores opaque ciphertext and never receives plaintext content or original filenames.
2. **Separation of Custody**: Exposure of S3 credentials or a misconfigured bucket alone cannot decrypt stored objects or staging chunks without `ENCRYPTION_KEY` held on the 0x40 Cloud host (or the offline PQ recovery key for `FlagE2EE` files and `_0x40/manifest.enc`).
3. **Checksum Compatibility & Verified Migrations**: `S3_CHECKSUM_MODE` defaults to `when_required` for Cloudflare R2, Backblaze B2, Yandex Cloud, Selectel, Ceph, and MinIO compatibility (optional `required`), and `0x40-migrate` streams back and SHA-256-verifies multipart objects before `--delete-source` removes any source object.
4. **Recommended S3 Hardening**:
   * **Block all public access** on the target bucket.
   * Use an **HTTPS** endpoint URL (`https://...`) for all remote S3 providers.
   * Create a **dedicated least-privilege IAM user/token** scoped strictly to the target bucket (and optional `S3_PREFIX/*`) with only `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject`, `s3:AbortMultipartUpload`, and `s3:ListBucket` permissions. Offline `0x40 rescue --s3` works even with a read-only `s3:GetObject`-only IAM policy.
   * Align bucket versioning or lifecycle rules with your retention policy (permanent deletes in 0x40 Cloud issue `DeleteObject` / batch `DeleteObjects`).

---

## 7. Operational Hardening Checklist

Before exposing an instance to the public internet:

- [ ] Serve behind HTTPS (`DOMAIN=cloud.example.com` with bundled Caddy, or an external TLS proxy per [docs/reverse-proxy.md](docs/reverse-proxy.md)) so TLS 1.3, HSTS, `Secure` cookies, WebAuthn Passkeys, and browser `crypto.subtle` WASM SRI are all active.
- [ ] Verify `.env` permissions are `600` (`chmod 600 .env`) and back up `.env` (or `/data/.0x40-secrets.env` in AIO mode) separately from data backups ([docs/backup-and-restore.md](docs/backup-and-restore.md)). **Losing `ENCRYPTION_KEY` makes all server-managed encrypted files permanently unrecoverable.**
- [ ] Pin a stable release tag in `.env` (e.g., `IMAGE_TAG=v2.13.0`) rather than `:edge` or `:latest` for production workloads.
- [ ] Complete the First-Run Setup Wizard immediately to create the initial `admin` account, enroll **2FA (TOTP)** and/or a **Passkey**, store backup codes offline, and keep `DISABLE_REGISTRATION=true`.
- [ ] Generate an offline hybrid PQ recovery key (`0x40 keygen --out recovery-kit.txt`) and configure the public key in **Admin → Crypto & Maintenance** so `_0x40/manifest.enc` enables offline recovery ([docs/disaster-recovery.md](docs/disaster-recovery.md)).
- [ ] Keep `OIDC_AUTO_REGISTER=false`, `OIDC_AUTO_LINK_BY_EMAIL=false`, and `TRUSTED_PROXY_AUTO_REGISTER=false` unless your upstream IdP/proxy strictly gates access, and narrow `TRUSTED_PROXY_CIDRS` to the exact proxy `/32` ([docs/sso-oidc-passkeys.md](docs/sso-oidc-passkeys.md)).
- [ ] Configure a host firewall (e.g., `ufw`) allowing only SSH and ports `80`/`443` (TCP + UDP 443 for HTTP/3); in AIO mode keep `BIND_ADDR=127.0.0.1` behind your reverse proxy.
- [ ] Keep Docker images patched (`docker compose pull && docker compose up -d`) and test your database and storage restores regularly.

---

## 8. Supported Versions & Vulnerability Disclosure

| Version | Security Updates |
| --- | --- |
| **v2.13.x (current)** | Actively supported |
| **v2.0.x – v2.12.x** | Upgrade to `v2.13.0+` |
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
