# Disaster Recovery, Key Rotation & Storage Migration

This runbook covers three critical lifecycle operations:
1. **Offline Post-Quantum Disaster Recovery** (`_0x40/manifest.enc` + `0x40 rescue`) — recovering all files from S3 or local disk with **no running server, no database, and no `ENCRYPTION_KEY`**.
2. **Zero-Downtime O(1) `ENCRYPTION_KEY` Rotation** (`ENCRYPTION_KEY_PREVIOUS`).
3. **Raw-Ciphertext Storage Migration (`Local ↔ S3`)** via `0x40-migrate`.

---

## 1. Offline Post-Quantum Disaster Recovery (`0x40 rescue`)

When configured, 0x40 Cloud periodically (every 6 hours, plus on demand and immediately after `RotateActiveKEK`) writes `_0x40/manifest.enc` to your storage backend. This hybrid post-quantum envelope (`0X40PQEN`, using `X25519 + ML-KEM-768` with the **RFC 5869 `info`-bound PQ hybrid combiner `v2`** + `AES-256-GCM`) seals the **CRIME/BREACH-safe `v2` rescue manifest (`0X40RMV2`)** under an offline public key (`0x40_pqpub_...`). The corresponding private key (`0x40_pqsec_...`) never touches the server.

Key properties of the `0X40RMV2` rescue manifest and `v2` hybrid combiner:
- **CRIME/BREACH-safe layout (`0X40RMV2`)**: KEK epochs are serialized in an **uncompressed KEK header** followed by a separate **gzip-compressed metadata section** (users, files, and Copy-on-Write versions), preventing compression-oracle cross-talk between high-entropy KEK material and user-controlled filenames/paths.
- **Paginated DB reads & safe trashed version paths**: Manifest snapshots stream metadata from PostgreSQL/SQLite using paginated queries (avoiding O(N) single-query memory spikes) and normalize trashed file/version paths safely so offline restores never collide or escape the output root.
- **Backward compatibility**: `0x40 rescue` and `0x40 decrypt` continue to decrypt legacy `v1` rescue manifests and `v1` PQ hybrid combiner envelopes seamlessly alongside `0X40RMV2` and `v2` envelopes.

### Step 1: Generate an Offline Recovery Keypair (On a Trusted Local Machine)

Download the static `0x40` CLI binary from [GitHub Releases](https://github.com/Dreamer0iQ/0x40-cloud/releases) and generate the keypair **locally** (never on the VPS):

```bash
0x40 keygen --out recovery-kit.txt
```

This creates `recovery-kit.txt` with mode `0600` containing:
- `0x40_pqpub_...` (public encapsulation key — safe to upload to your server)
- `0x40_pqsec_...` (private decapsulation key — **keep strictly offline** in a password manager, encrypted USB drive, or printed backup)

`--out` refuses to overwrite an existing recovery kit file unless `--force` is explicitly passed, protecting against accidentally clobbering an active keypair.

### Step 2: Register the Public Key & Sync `_0x40/manifest.enc`

1. Sign in to 0x40 Cloud as an administrator and open **Admin → Crypto & Maintenance**.
2. Paste your `0x40_pqpub_...` public key and save (`PUT /api/admin/crypto/pq-recovery/public-key`).
3. Click **Sync Manifest** (`POST /api/admin/crypto/manifest/sync`) to write `_0x40/manifest.enc` immediately to your storage backend.
   *(Both actions are guarded by `authLimiter` and require admin step-up re-authentication sharing `twoFAUserScope`: `current_password` for local-password accounts, or a fresh 10-minute SSO step-up `StepUpVerifiedAt` — via OIDC `prompt=login&max_age=0` + fresh `auth_time`, or initial 10-minute account onboarding only on header-only ForwardAuth; recurring ForwardAuth step-up requires setting a local password in **Settings → Profile & Password** or using OIDC — for passwordless accounts, plus a live TOTP/backup code when 2FA is enabled. All crypto admin actions record the authenticated admin's real `actor_id` in the audit log.)*

### Step 3: Verify Offline Recovery (Dry Check, Zero Plaintext Written)

Test your recovery kit against your live S3 bucket (works even with a read-only `s3:GetObject`-only IAM policy — `0x40 rescue --s3` performs direct `GetObject` fetches and zero `ListObjectsV2` calls):

```bash
S3_ACCESS_KEY="your-read-only-key" \
S3_SECRET_KEY="your-read-only-secret" \
  0x40 rescue --s3 \
    --s3-bucket my-bucket \
    --s3-endpoint https://s3.example.com \
    --s3-region us-east-1 \
    --key recovery-kit.txt \
    --verify-only
```

Notes:
- For **AWS S3**, omit `--s3-endpoint`.
- For **MinIO** or path-style endpoints, add `--s3-path-style` (or `S3_USE_PATH_STYLE=true`).
- If you set `S3_PREFIX`, pass `--s3-prefix <prefix>` (or `S3_PREFIX=...`).
- Standard `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_REGION` environment variables are also recognized automatically.
- For **local disk dumps**, replace `--s3 ...` with `--source ./backend/storage`.

`--verify-only` decrypts `_0x40/manifest.enc`, decrypts and verifies every object's AEAD GCM tags and full-file SHA-256 in a constant-memory stream, and **exits non-zero** if any object is missing or fails AEAD/integrity verification (safe for automated backup checks).

### Step 4: Full Offline Restore to Disk

Reconstruct the entire directory hierarchy locally (created strictly with `0700` directories and `0600` files, rejecting any path traversal or symlink escape):

```bash
S3_ACCESS_KEY="your-read-only-key" \
S3_SECRET_KEY="your-read-only-secret" \
  0x40 rescue --s3 \
    --s3-bucket my-bucket \
    --s3-endpoint https://s3.example.com \
    --s3-region us-east-1 \
    --key recovery-kit.txt \
    --out ./restored
```

Useful optional flags:
- `--user <username>` — restore only a specific user's files.
- `--versions` — also restore historical Copy-on-Write file versions (using safe normalized paths, including trashed versions).
- `--json` — emit machine-readable verification/restore summary.

Offline-key PQ Drop-Box files (`FlagE2EE`) encrypted to the same recovery keypair (`v2` or legacy `v1` PQ hybrid combiner) are decrypted automatically during `rescue` (or individually via `0x40 decrypt --key recovery-kit.txt --object-key <users/uid/uuid.enc> file.0x40enc ./file`).

---

## 2. Zero-Downtime O(1) `ENCRYPTION_KEY` Rotation

0x40 Cloud uses a two-tier key hierarchy: per-file DEKs are wrapped by versioned storage KEKs stored in `encryption_keys`, which are themselves wrapped by `HKDF-SHA256(ENCRYPTION_KEY, "kek-wrap")`. Rotating `ENCRYPTION_KEY` re-wraps all existing KEK rows, user TOTP secrets, and encrypted notification secrets on startup in milliseconds, **automatically rotates the active storage KEK (`KEKID++`)** so newly uploaded files use a fresh KEK epoch, and preserves historical `pat-pepper`, `backup-pepper`, `audit-chain-v1`, and `dropbox-receipt-v2` HMAC keys — **zero stored files or S3 objects are re-encrypted or re-uploaded**.

> **Never rotate a second time while `ENCRYPTION_KEY_PREVIOUS` is still set.** Complete cleanup (clearing `ENCRYPTION_KEY_PREVIOUS` and restarting) before performing another rotation.

### Multi-Container (`docker-compose.yml` + `.env`)

1. **Back up secrets and database first** (see [docs/backup-and-restore.md](backup-and-restore.md)).
2. **Generate a new 256-bit Master Key**:
   ```bash
   openssl rand -hex 32
   ```
3. **Update `.env`**:
   - Copy the current `ENCRYPTION_KEY` value into `ENCRYPTION_KEY_PREVIOUS`.
   - Paste the newly generated key into `ENCRYPTION_KEY`.
   ```env
   ENCRYPTION_KEY=<new-64-hex-key>
   ENCRYPTION_KEY_PREVIOUS=<old-64-hex-key>
   ```
4. **Restart `backend` and verify re-wrap**:
   ```bash
   docker compose up -d backend
   docker compose logs --tail=50 backend
   ```
   Verify `/readyz` returns `200 OK`, download an existing file, and check **Admin → Audit Log** (`GET /api/admin/audit/verify`) returns `"valid": true`.
5. **Remove `ENCRYPTION_KEY_PREVIOUS` and restart once more**:
   Clear `ENCRYPTION_KEY_PREVIOUS=` in `.env` so the retired master key is no longer present in the live container environment, then recreate the container:
   ```bash
   docker compose up -d backend
   ```
   *(If you use the `0x40-cloud` host TUI on multi-container stacks, its key-rotation flow automates updating `.env` with a `0600` `.env.bak` backup and guards against double-rotation while `ENCRYPTION_KEY_PREVIOUS` is set.)*

### Single-Container All-in-One (`docker-compose.aio.yml`)

`docker-compose.aio.yml` forwards `${ENCRYPTION_KEY:-}` and `${ENCRYPTION_KEY_PREVIOUS:-}` from your host `.env` (or environment) directly into the `0x40-cloud` container.

1. **Back up secrets and SQLite DB first** (see [docs/backup-and-restore.md](backup-and-restore.md)). If your AIO instance used auto-generated secrets, retrieve the current `ENCRYPTION_KEY` from your vault backup or from `/data/.0x40-secrets.env`.
2. **Generate a new 256-bit Master Key**:
   ```bash
   openssl rand -hex 32
   ```
3. **Set both keys in `.env` alongside `docker-compose.aio.yml`**:
   ```env
   ENCRYPTION_KEY=<new-64-hex-key>
   ENCRYPTION_KEY_PREVIOUS=<old-64-hex-key>
   ```
4. **Recreate the AIO container and verify re-wrap**:
   ```bash
   docker compose -f docker-compose.aio.yml up -d
   docker compose -f docker-compose.aio.yml logs --tail=50 0x40-cloud
   ```
   Verify `/readyz` returns `200 OK`, download an existing file, and confirm **Admin → Audit Log** (`GET /api/admin/audit/verify`) returns `"valid": true`.
5. **Clear `ENCRYPTION_KEY_PREVIOUS` and persist the new `ENCRYPTION_KEY` safely**:
   > **Important (`entrypoint-aio.sh` secret-file behavior):** `entrypoint-aio.sh` intentionally **never overwrites `/data/.0x40-secrets.env`** when `ENCRYPTION_KEY` is supplied via environment variables.
   - **Recommended (`.env`-managed AIO):** Clear only `ENCRYPTION_KEY_PREVIOUS=` in `.env`, **keep the new `ENCRYPTION_KEY=<new-64-hex-key>` in `.env`**, and recreate:
     ```bash
     docker compose -f docker-compose.aio.yml up -d
     ```
   - **Switching back to `/data/.0x40-secrets.env`:** If you want to unset `ENCRYPTION_KEY` from `.env`, you **must** first update `ENCRYPTION_KEY='<new-64-hex-key>'` inside `/data/.0x40-secrets.env` (keeping mode `0600` and owner `PUID:PGID`, preserving `JWT_SECRET`), and only then remove `ENCRYPTION_KEY` and `ENCRYPTION_KEY_PREVIOUS` from `.env` and recreate the container. Unsetting `ENCRYPTION_KEY` from `.env` while `/data/.0x40-secrets.env` still holds the old key will cause startup to fail unwrapping the newly re-wrapped KEKs.

> **Rotating active file KEK epochs (`KEKID++`)**: To rotate the symmetric KEK used for *newly* uploaded files without changing `ENCRYPTION_KEY`, click **Rotate File KEK** (`POST /api/admin/crypto/rotate-kek`, guarded by `authLimiter` and requiring admin step-up re-authentication sharing `twoFAUserScope`) in **Admin → Crypto & Maintenance**. When PQ disaster recovery is configured, `RotateActiveKEK` automatically triggers an **immediate `SyncManifest`** so `_0x40/manifest.enc` captures the new KEK epoch right away (you can also click **Sync Manifest** on demand at any time).

---

## 3. Raw-Ciphertext Storage Migration (`Local ↔ S3` via `0x40-migrate`)

The bundled `/app/0x40-migrate` binary streams raw `0X40V2` ciphertext objects (and `_0x40/manifest.enc`) directly between Local Disk and any S3-compatible bucket without ever reading `ENCRYPTION_KEY` or decrypting any file.

Safety guarantees built into `0x40-migrate`:
- **Honest end-to-end SHA-256 verification (including multipart objects)**: Verifies exact **SHA-256 digests** on both newly copied and already-present destination objects (safe, idempotent resume). For S3 multipart objects where ETag/metadata alone cannot prove byte-level integrity, `0x40-migrate` **streams the destination object back and computes its full SHA-256** before confirming verification or allowing `--delete-source` to remove any source object.
- **Scoped `--update-db` cutover**: Updates `files.storage_backend` and `file_versions.storage_backend` strictly for `VerifiedSourceKeys` in 500-key batches so unverified objects are never switched prematurely.
- **S3 checksum compatibility (`S3_CHECKSUM_MODE`)**: Defaults to `S3_CHECKSUM_MODE=when_required` for broad compatibility with Cloudflare R2, Backblaze B2, Yandex Cloud, Selectel, Ceph, and MinIO (set `S3_CHECKSUM_MODE=required` if you intentionally want AWS SDK v2 to send request checksum headers unconditionally).
- Restricts empty-prefix scans strictly to `users/`, `thumbs/`, and `_0x40/` (never copies SQLite DBs or stray files).
- Executes `--delete-source` in a **second pass only if Pass 1 completes with zero failures**.
- Always execute as unprivileged UID/GID `--user "${PUID:-1000}:${PGID:-1000}"`.

### Migrating Local Disk → S3 (`local-to-s3`)

1. **Add your S3 credentials to `.env`** (`S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET`, `S3_ACCESS_KEY`, `S3_SECRET_KEY`, `S3_USE_PATH_STYLE`, `S3_CHECKSUM_MODE=when_required`, `S3_PREFIX`), keeping `STORAGE_BACKEND=local` for now, and recreate `backend` so the container sees the S3 variables:
   ```bash
   docker compose up -d backend
   ```
2. **Dry run** (scans local objects and verifies connectivity to both backends without copying or modifying the DB):
   ```bash
   docker compose exec --user "${PUID:-1000}:${PGID:-1000}" backend \
     ./0x40-migrate --direction local-to-s3 --dry-run
   ```
3. **Copy and SHA-256 verify all ciphertext objects** (adjust `--concurrency` 1–32 as needed):
   ```bash
   docker compose exec --user "${PUID:-1000}:${PGID:-1000}" backend \
     ./0x40-migrate --direction local-to-s3 --concurrency 4
   ```
4. **Cut over cleanly** (pause traffic or run a final incremental pass with `--update-db` to catch any objects written during Step 3 and atomically update `files.storage_backend` and `file_versions.storage_backend` in the database):
   ```bash
   docker compose exec --user "${PUID:-1000}:${PGID:-1000}" backend \
     ./0x40-migrate --direction local-to-s3 --update-db
   ```
5. **Switch `STORAGE_BACKEND=s3` in `.env` and restart**:
   ```bash
   docker compose up -d backend
   ```
   Verify `/readyz`, test downloading existing files and uploading a new file, and trigger **Sync Manifest** in **Admin → Crypto & Maintenance** so `_0x40/manifest.enc` is up to date on S3.
6. **Optional: Delete verified local source ciphertext** once you have confirmed everything works on S3 (verifies destination SHA-256, streaming back multipart objects, before deleting any source file):
   ```bash
   docker compose exec --user "${PUID:-1000}:${PGID:-1000}" backend \
     ./0x40-migrate --direction local-to-s3 --delete-source
   ```

### Migrating S3 → Local Disk (`s3-to-local`)

Follow the exact same sequence with `--direction s3-to-local`:
1. Ensure `./backend/storage` exists with mode `0700` and owner `${PUID:-1000}:${PGID:-1000}` and enough free disk space.
2. Run `--direction s3-to-local --dry-run`, then `--direction s3-to-local`, then `--direction s3-to-local --update-db`.
3. Switch `STORAGE_BACKEND=local` in `.env`, run `docker compose up -d backend`, verify downloads, and optionally run `--direction s3-to-local --delete-source`.

*(In Single-Container AIO mode, invoke the same flags via `docker compose -f docker-compose.aio.yml exec --user "${PUID:-1000}:${PGID:-1000}" 0x40-cloud /app/0x40-migrate ...`.)*
