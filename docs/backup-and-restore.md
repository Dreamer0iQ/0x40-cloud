# Backup & Restore

A complete 0x40 Cloud backup consists of three independent pieces: **cryptographic secrets**, the **metadata database** (SQLite WAL or PostgreSQL), and the **encrypted object store** (local disk or S3).

> **Keep secrets separate from data backups.** Store `.env` or `/data/.0x40-secrets.env` in a password manager or encrypted offline vault rather than inside the same archive or bucket as your database and ciphertext objects. That way a leaked storage backup remains unreadable, while losing your server never locks you out of your data.

---

## 1. Backing Up Secrets

Losing `ENCRYPTION_KEY` makes all server-managed encrypted files permanently unrecoverable (unless you configured an offline PQ recovery manifest — see [docs/disaster-recovery.md](disaster-recovery.md)).

### Multi-Container (`docker-compose.yml`)
Back up your root `.env` file (`chmod 600 .env`) — specifically:
- `ENCRYPTION_KEY` (and `ENCRYPTION_KEY_PREVIOUS` if mid-rotation)
- `JWT_SECRET`
- `DB_PASSWORD`, `REDIS_PASSWORD`
- `S3_*` credentials (if using S3)

### Single-Container AIO (`docker-compose.aio.yml`)
If you did not supply `ENCRYPTION_KEY` and `JWT_SECRET` as explicit environment variables, `entrypoint-aio.sh` generates and persists them once in `/data/.0x40-secrets.env` (`chmod 600`). Copy it out to a secure location:

```bash
docker cp 0x40-cloud:/data/.0x40-secrets.env ./0x40-secrets.env.bak
chmod 600 ./0x40-secrets.env.bak
# Import into your password manager / encrypted vault, then securely remove the local copy
```

---

## 2. Backing Up the Metadata Database

### Single-Container AIO (SQLite WAL)

**Why you must NOT run raw `cp /data/0x40.db` while the container is running:**
0x40 Cloud opens SQLite in **WAL mode** (`PRAGMA journal_mode=WAL;`). Active writes live in `/data/0x40.db-wal` alongside shared index state in `/data/0x40.db-shm` until checkpointed. Copying only `0x40.db` — or copying all three files while a transaction or checkpoint is in flight — can produce a torn, corrupted backup.

#### Option A: Safe Online Backup via SQLite Backup API (Zero Downtime)
Use `sqlite3`'s `.backup` command, which acquires a safe read snapshot across the main DB and WAL log without stopping 0x40 Cloud.

If you bind-mount `/data` on the host (e.g., `./data:/data`), run as the same UID/GID that owns `./data` (`PUID:PGID`):

```bash
mkdir -p ./backups && chmod 700 ./backups
TS="$(date -u +%Y%m%dT%H%M%SZ)"
(umask 077 && sqlite3 ./data/0x40.db ".backup './backups/0x40-${TS}.db'")
chmod 600 "./backups/0x40-${TS}.db"
sqlite3 "./backups/0x40-${TS}.db" "PRAGMA integrity_check;"
# Expected output: ok
```

If you use the default named Docker volume (`0x40_data`) from `docker-compose.aio.yml` (the minimal AIO image does not ship `sqlite3`, so run it via a one-shot Alpine helper container sharing the volume). Running `sqlite3` as `${PUID:-1000}:${PGID:-1000}` via `su-exec` with `umask 077` ensures SQLite never creates `root:root`-owned `-wal`/`-shm` files inside `/data` (which would lock out the running non-root container) and writes a `0600` backup snapshot owned by your operator UID/GID. Integrity verification runs inside the same helper container before exiting so host `sqlite3` is not required:

```bash
# Ensure ./backups is owned by ${PUID:-1000}:${PGID:-1000} so su-exec never hits EACCES
# (prefix chown with sudo if running as a different non-root UID)
mkdir -p ./backups && chmod 700 ./backups
chown "${PUID:-1000}:${PGID:-1000}" ./backups
TS="$(date -u +%Y%m%dT%H%M%SZ)"
DATA_VOL="$(docker inspect -f '{{ range .Mounts }}{{ if eq .Destination "/data" }}{{ .Name }}{{ end }}{{ end }}' 0x40-cloud)"

docker run --rm \
  -e "TS=${TS}" \
  -e "PUID=${PUID:-1000}" \
  -e "PGID=${PGID:-1000}" \
  -v "${DATA_VOL}:/data" \
  -v "$(pwd)/backups:/backup" \
  alpine:3.24 sh -ec '
    apk add --no-cache sqlite su-exec >/dev/null
    exec su-exec "${PUID}:${PGID}" sh -ec '\''
      umask 077
      out="/backup/0x40-${TS}.db"
      sqlite3 /data/0x40.db ".backup ${out}"
      chmod 600 "$out"
      res="$(sqlite3 "$out" "PRAGMA integrity_check;")"
      echo "$res"
      [ "$res" = "ok" ]
    '\''
  '
# Expected output: ok (exits non-zero if integrity_check fails)
```

#### Option B: Cold (Offline) Backup
If `sqlite3` is unavailable, stop the container cleanly so SQLite checkpoints and closes the WAL before copying:

```bash
docker compose -f docker-compose.aio.yml stop 0x40-cloud
# Copy /data/0x40.db (and any remaining -wal/-shm files) with mode 0600
docker compose -f docker-compose.aio.yml start 0x40-cloud
```

### Multi-Container (`docker-compose.yml`, PostgreSQL 16)

Use `pg_dump` in custom compressed format (`-Fc`) for consistent online backups without downtime:

```bash
mkdir -p ./backups && chmod 700 ./backups
DUMP_FILE="./backups/0x40_cloud-$(date -u +%Y%m%dT%H%M%SZ).dump"
(umask 077 && docker compose exec -T postgres pg_dump -U postgres -Fc 0x40_cloud > "$DUMP_FILE")
chmod 600 "$DUMP_FILE"
```

Verify the latest dump archive structure:

```bash
LATEST="$(ls -1t ./backups/0x40_cloud-*.dump | head -n1)"
docker compose exec -T postgres pg_restore --list < "$LATEST" | head -n 20
```

---

## 3. Backing Up Encrypted Object Storage

Objects under `users/` and `thumbs/` are immutable, opaque `0X40V2` ciphertext blobs (overwrites allocate new UUID keys via Copy-on-Write versioning, so file and thumbnail blobs are never modified in place), while `_0x40/manifest.enc` is an atomically replaced `0X40PQEN` hybrid-encrypted disaster-recovery snapshot (and transient shared-storage S3 upload chunks under `_0x40/upload-chunks/` are per-chunk `AES-256-GCM` encrypted and removed on upload completion or GC). Because data blobs are never mutated in place, incremental sync tools work cleanly while the server is online.

### Local Storage (`STORAGE_BACKEND=local`)
- **Multi-container**: objects live in `./backend/storage` on the host.
- **AIO**: objects live in `/data/storage` inside the `0x40_data` volume.

Sync to off-site backup storage with `rsync`, `restic`, or `borg`:

```bash
# Example: incremental mirror of multi-container local ciphertext
rsync -a --delete ./backend/storage/ /mnt/backups/0x40-storage/
```

For AIO named volume backups:

```bash
DATA_VOL="$(docker inspect -f '{{ range .Mounts }}{{ if eq .Destination "/data" }}{{ .Name }}{{ end }}{{ end }}' 0x40-cloud)"
docker run --rm \
  -v "${DATA_VOL}:/data:ro" \
  -v /mnt/backups/0x40-storage:/backup \
  alpine:3.24 sh -ec 'cp -a /data/storage/. /backup/'
```

### S3-Compatible Storage (`STORAGE_BACKEND=s3`)
- Enable **bucket versioning** and an object lifecycle rule (e.g., expire non-current versions after 30 days) on your bucket. Permanent deletes and Trash purges in 0x40 Cloud issue `DeleteObject` / batch `DeleteObjects`, so bucket versioning guards against accidental deletion or compromised API credentials.
- Optionally replicate your bucket to a second region/provider (`rclone sync s3-primary:my-bucket s3-backup:my-bucket-backup`).
- Configure the **Post-Quantum Disaster Recovery Manifest** (`_0x40/manifest.enc`) so your S3 bucket stays independently recoverable via `0x40 rescue --s3` even if your database backup is lost — see [docs/disaster-recovery.md](disaster-recovery.md).

---

## 4. Restore Procedures

### Restoring Single-Container AIO (SQLite WAL)

1. Stop the AIO container:
   ```bash
   docker compose -f docker-compose.aio.yml down
   ```
2. Export your separately stored `0x40-secrets.env.bak` from your password manager / encrypted vault to a private temporary path (for example, `./0x40-secrets.env.bak` with `chmod 600` — **never** keep it inside `./backups/`). *(Skip mounting the secrets file if you pass `ENCRYPTION_KEY` and `JWT_SECRET` directly via `.env`.)*
3. Restore `/data/0x40.db` (removing any stale `0x40.db-wal` and `0x40.db-shm` files so SQLite does not replay old WAL pages onto the restored DB), `/data/.0x40-secrets.env` (from its separate secrets mount), and `/data/storage/`. Replace `<TIMESTAMP>` with your chosen snapshot filename (e.g., `20261214T120000Z`):
   ```bash
   DATA_VOL="$(docker volume ls -q --filter name=0x40_data | head -n 1)"
   DATA_VOL="${DATA_VOL:-0x40-cloud_0x40_data}"
   docker volume inspect "$DATA_VOL" >/dev/null 2>&1 || \
     docker volume create \
       --label com.docker.compose.project=0x40-cloud \
       --label com.docker.compose.volume=0x40_data \
       "$DATA_VOL" >/dev/null
   docker run --rm \
     -e "PUID=${PUID:-1000}" \
     -e "PGID=${PGID:-1000}" \
     -v "${DATA_VOL}:/data" \
     -v "$(pwd)/backups/0x40-<TIMESTAMP>.db:/restore/0x40.db:ro" \
     -v "$(pwd)/0x40-secrets.env.bak:/secrets/0x40-secrets.env.bak:ro" \
     -v /mnt/backups/0x40-storage:/storage_backup:ro \
     alpine:3.24 sh -ec '
       umask 077
       rm -f /data/0x40.db /data/0x40.db-wal /data/0x40.db-shm
       cp /restore/0x40.db /data/0x40.db
       cp /secrets/0x40-secrets.env.bak /data/.0x40-secrets.env
       mkdir -p /data/storage
       cp -a /storage_backup/. /data/storage/
       chown -R "${PUID}:${PGID}" /data
       chmod 700 /data /data/storage
       chmod 600 /data/0x40.db /data/.0x40-secrets.env
     '
   # Remove the temporary host copy of the secrets file after verifying the restore
   rm -f ./0x40-secrets.env.bak
   ```
4. Start the container:
   ```bash
   docker compose -f docker-compose.aio.yml up -d
   ```

### Restoring Multi-Container Stack (PostgreSQL + Local/S3)

1. Restore `.env` from your separate secrets vault (`chmod 600 .env`) and local storage if `STORAGE_BACKEND=local` (run `chmod 700` **after** `rsync -a`, since `rsync -a` preserves the backup source directory mode):
   ```bash
   mkdir -p ./backend/storage
   rsync -a /mnt/backups/0x40-storage/ ./backend/storage/
   chmod 700 ./backend/storage
   sudo chown -R "${PUID:-1000}:${PGID:-1000}" ./backend/storage
   ```
2. Start PostgreSQL alone and restore the specific dump snapshot (replace `<TIMESTAMP>` with your dump timestamp):
   ```bash
   docker compose up -d postgres
   # Wait until postgres reports healthy:
   docker compose ps postgres

   docker compose exec -T postgres \
     pg_restore -U postgres -d 0x40_cloud --clean --if-exists \
     < ./backups/0x40_cloud-<TIMESTAMP>.dump
   ```
3. Start the full stack:
   ```bash
   docker compose up -d
   ```

---

## 5. Post-Restore Verification Checklist

Run these checks after every restore (and periodically on a staging container to prove your backups actually work):

- [ ] **Permissions**: `.env` (or `/data/.0x40-secrets.env`) is `0600`; `./backend/storage` (or `/data/storage`) is `0700` owned by `${PUID:-1000}:${PGID:-1000}`.
- [ ] **Health & Readiness**: Both probes return `200 OK`:
  ```bash
  curl -fsS http://127.0.0.1:8080/health && echo
  curl -fsS http://127.0.0.1:8080/readyz && echo
  ```
  *(On multi-container behind Caddy, query `https://<your-domain>/health` and `/readyz`.)*
- [ ] **SQLite Integrity (AIO)**: `PRAGMA integrity_check;` returns `ok`.
- [ ] **Authentication & Decryption**: Log in as an admin account, download a known file, and verify its SHA-256 matches the expected digest in the File Inspector.
- [ ] **Audit Log Chain**: In **Admin → Audit Log** (or `GET /api/admin/audit/verify`), confirm `"valid": true` across all entries.
- [ ] **Redis Ephemeral State**: In multi-container mode, Redis only holds ephemeral rate-limit/cache state; active sessions remain persisted in PostgreSQL, so starting with a fresh Redis volume does not lose user data.
