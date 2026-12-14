#!/bin/sh
set -e

DATA_DIR="${DATA_DIR:-/data}"
STORAGE_DIR="${STORAGE_PATH:-${DATA_DIR}/storage}"
UPLOAD_DIR="${TEMP_UPLOAD_DIR:-${DATA_DIR}/tmp}"
SQLITE_PATH="${DB_SQLITE_PATH:-${DATA_DIR}/0x40.db}"
SQLITE_DIR="$(dirname "$SQLITE_PATH")"
SECRETS_FILE="${DATA_DIR}/.0x40-secrets.env"

PUID="${PUID:-1000}"
PGID="${PGID:-1000}"
case "$PUID" in
	''|0|*[!0-9]*) PUID=1000 ;;
esac
case "$PGID" in
	''|0|*[!0-9]*) PGID=1000 ;;
esac

ensure_ownership() {
	dir="$1"
	[ -d "$dir" ] && [ ! -L "$dir" ] || return 0
	current_owner="$(stat -c '%u:%g' "$dir" 2>/dev/null || echo '')"
	if [ "$current_owner" != "${PUID}:${PGID}" ]; then
		chown -R "${PUID}:${PGID}" "$dir"
	fi
}

ensure_file_ownership() {
	file="$1"
	[ -f "$file" ] && [ ! -L "$file" ] || return 0
	current_owner="$(stat -c '%u:%g' "$file" 2>/dev/null || echo '')"
	if [ "$current_owner" != "${PUID}:${PGID}" ]; then
		chown "${PUID}:${PGID}" "$file"
	fi
}

# Phase 1: If started as root, prepare /data ownership for PUID:PGID and immediately
# re-exec this script as the unprivileged runtime user. NEVER read or source secrets as root.
if [ "$(id -u)" = "0" ]; then
	mkdir -p "$DATA_DIR" "$STORAGE_DIR" "$UPLOAD_DIR"
	if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ]; then
		mkdir -p "$SQLITE_DIR"
	fi

	ensure_ownership "$DATA_DIR"
	ensure_ownership "$STORAGE_DIR"
	ensure_ownership "$UPLOAD_DIR"
	if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ]; then
		ensure_ownership "$SQLITE_DIR"
	fi
	ensure_file_ownership "$SECRETS_FILE"
	if [ -f "$SECRETS_FILE" ] && [ ! -L "$SECRETS_FILE" ]; then
		chmod 600 "$SECRETS_FILE" 2>/dev/null || true
	fi
	ensure_file_ownership "$SQLITE_PATH"
	ensure_file_ownership "${SQLITE_PATH}-wal"
	ensure_file_ownership "${SQLITE_PATH}-shm"
	chmod 700 "$STORAGE_DIR" "$UPLOAD_DIR" 2>/dev/null || true

	exec su-exec "${PUID}:${PGID}" "$0" "$@"
fi

# Phase 2: Strictly unprivileged execution (id -u != 0).
mkdir -p "$DATA_DIR" "$STORAGE_DIR" "$UPLOAD_DIR"
if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ]; then
	mkdir -p "$SQLITE_DIR"
fi

# Strict non-executing KEY=VALUE reader (never uses shell `.` / `source` / `eval`).
read_secret_kv() {
	file="$1"
	key="$2"
	[ -f "$file" ] && [ ! -L "$file" ] || return 0
	line="$(grep -E "^${key}=" "$file" 2>/dev/null | head -n 1 || true)"
	[ -n "$line" ] || return 0
	val="$(printf '%s' "$line" | cut -d'=' -f2- | tr -d '\r')"
	case "$val" in
		\'*\')
			val="${val#\'}"
			val="${val%\'}"
			;;
		\"*\")
			val="${val#\"}"
			val="${val%\"}"
			;;
	esac
	# Strict allowlist matching hex/base64/URL-safe secret characters only.
	if ! printf '%s' "$val" | grep -Eq '^[A-Za-z0-9+/=_-]{32,512}$'; then
		echo "Warning: ignoring malformed ${key} entry in ${file}" >&2
		return 0
	fi
	printf '%s' "$val"
}

# Preserve any secrets explicitly supplied via container environment variables.
ENV_JWT_SECRET="${JWT_SECRET:-}"
ENV_ENCRYPTION_KEY="${ENCRYPTION_KEY:-}"

FILE_JWT_SECRET="$(read_secret_kv "$SECRETS_FILE" "JWT_SECRET")"
FILE_ENCRYPTION_KEY="$(read_secret_kv "$SECRETS_FILE" "ENCRYPTION_KEY")"

JWT_SECRET="${ENV_JWT_SECRET:-$FILE_JWT_SECRET}"
ENCRYPTION_KEY="${ENV_ENCRYPTION_KEY:-$FILE_ENCRYPTION_KEY}"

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
	{
		printf '# Auto-generated 0x40 Cloud AIO cryptographic secrets.\n'
		printf '# IMPORTANT: Back up this file alongside your /data volume to preserve access to encrypted files!\n'
		printf "JWT_SECRET='%s'\n" "$JWT_SECRET"
		printf "ENCRYPTION_KEY='%s'\n" "$ENCRYPTION_KEY"
	} > "$tmp_file"
	chmod 600 "$tmp_file"
	mv "$tmp_file" "$SECRETS_FILE"
	umask "$old_umask"
	echo "✓ Generated persistent secrets in ${SECRETS_FILE} (chmod 600) — back up /data to preserve encrypted file access"
fi

export JWT_SECRET ENCRYPTION_KEY

chmod 700 "$STORAGE_DIR" "$UPLOAD_DIR" 2>/dev/null || true

exec /app/0x40-server "$@"
