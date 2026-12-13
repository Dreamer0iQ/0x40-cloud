#!/bin/sh
set -e

DATA_DIR="${DATA_DIR:-/data}"
STORAGE_DIR="${STORAGE_PATH:-${DATA_DIR}/storage}"
UPLOAD_DIR="${TEMP_UPLOAD_DIR:-${DATA_DIR}/tmp}"
SQLITE_PATH="${DB_SQLITE_PATH:-${DATA_DIR}/0x40.db}"
SECRETS_FILE="${DATA_DIR}/.0x40-secrets.env"

PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
case "$PUID" in
	''|*[!0-9]*) PUID=1000 ;;
esac
case "$PGID" in
	''|*[!0-9]*) PGID=1000 ;;
esac

mkdir -p "$DATA_DIR" "$STORAGE_DIR" "$UPLOAD_DIR"
SQLITE_DIR="$(dirname "$SQLITE_PATH")"
if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ]; then
	mkdir -p "$SQLITE_DIR"
fi

# Preserve any secrets explicitly supplied via container environment variables.
ENV_JWT_SECRET="${JWT_SECRET:-}"
ENV_ENCRYPTION_KEY="${ENCRYPTION_KEY:-}"

if [ -f "$SECRETS_FILE" ]; then
	# shellcheck disable=SC1090
	. "$SECRETS_FILE"
fi

if [ -n "$ENV_JWT_SECRET" ]; then
	JWT_SECRET="$ENV_JWT_SECRET"
fi
if [ -n "$ENV_ENCRYPTION_KEY" ]; then
	ENCRYPTION_KEY="$ENV_ENCRYPTION_KEY"
fi

rand_hex() {
	bytes="$1"
	if command -v openssl >/dev/null 2>&1; then
		openssl rand -hex "$bytes"
	else
		od -An -tx1 -N "$bytes" /dev/urandom | tr -d ' \n'
	fi
}

generated=0
if [ -z "${JWT_SECRET:-}" ]; then
	JWT_SECRET="$(rand_hex 48)"
	generated=1
fi
if [ -z "${ENCRYPTION_KEY:-}" ]; then
	ENCRYPTION_KEY="$(rand_hex 32)"
	generated=1
fi

if [ "$generated" -eq 1 ]; then
	old_umask="$(umask)"
	umask 077
	tmp_file="${SECRETS_FILE}.tmp.$$"
	cat > "$tmp_file" <<EOF
# Auto-generated 0x40 Cloud AIO cryptographic secrets.
# IMPORTANT: Back up this file alongside your /data volume to preserve access to encrypted files!
JWT_SECRET='${JWT_SECRET}'
ENCRYPTION_KEY='${ENCRYPTION_KEY}'
EOF
	chmod 600 "$tmp_file"
	mv "$tmp_file" "$SECRETS_FILE"
	umask "$old_umask"
	echo "✓ Generated persistent secrets in ${SECRETS_FILE} (chmod 600) — back up /data to preserve encrypted file access"
fi

export JWT_SECRET ENCRYPTION_KEY

chmod 700 "$STORAGE_DIR" "$UPLOAD_DIR" 2>/dev/null || true

if [ "$(id -u)" = "0" ]; then
	chown -R "${PUID}:${PGID}" "$DATA_DIR" "$STORAGE_DIR" "$UPLOAD_DIR"
	if [ -f "$SECRETS_FILE" ]; then
		chown "${PUID}:${PGID}" "$SECRETS_FILE"
		chmod 600 "$SECRETS_FILE"
	fi
	exec su-exec "${PUID}:${PGID}" /app/0x40-server "$@"
fi

exec /app/0x40-server "$@"
