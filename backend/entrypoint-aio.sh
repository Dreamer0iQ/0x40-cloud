#!/bin/sh
set -e

DATA_DIR="${DATA_DIR:-/data}"
STORAGE_DIR="${STORAGE_PATH:-${DATA_DIR}/storage}"
UPLOAD_DIR="${TEMP_UPLOAD_DIR:-${DATA_DIR}/tmp}"
SQLITE_PATH="${DB_SQLITE_PATH:-${DATA_DIR}/0x40.db}"
SQLITE_DIR="$(dirname "$SQLITE_PATH")"
SECRETS_FILE="${DATA_DIR}/.0x40-secrets.env"

normalize_id() {
	val="$1"
	case "$val" in
		''|0*|*[!0-9]*|??????*)
			printf '1000'
			return 0
			;;
	esac
	if [ "$val" -lt 1 ] || [ "$val" -gt 65534 ]; then
		printf '1000'
		return 0
	fi
	printf '%s' "$val"
}

PUID="$(normalize_id "${PUID:-1000}")"
PGID="$(normalize_id "${PGID:-1000}")"

safe_mkdir() {
	dir="$1"
	[ -n "$dir" ] && [ "$dir" != "." ] || return 0
	if [ -L "$dir" ]; then
		echo "ERROR: refusing to use symlink directory: ${dir}" >&2
		exit 1
	fi
	mkdir -p "$dir"
}

ensure_ownership() {
	dir="$1"
	[ -d "$dir" ] && [ ! -L "$dir" ] || return 0
	current_owner="$(stat -c '%u:%g' "$dir" 2>/dev/null || echo '')"
	if [ "$current_owner" != "${PUID}:${PGID}" ]; then
		chown -Rh "${PUID}:${PGID}" "$dir"
	fi
}

ensure_file_ownership() {
	file="$1"
	[ -f "$file" ] && [ ! -L "$file" ] || return 0
	current_owner="$(stat -c '%u:%g' "$file" 2>/dev/null || echo '')"
	if [ "$current_owner" != "${PUID}:${PGID}" ]; then
		chown -h "${PUID}:${PGID}" "$file"
	fi
}

safe_chmod_dir() {
	mode="$1"
	dir="$2"
	[ -d "$dir" ] && [ ! -L "$dir" ] || return 0
	chmod "$mode" "$dir" 2>/dev/null || true
}

safe_chmod_file() {
	mode="$1"
	file="$2"
	[ -f "$file" ] && [ ! -L "$file" ] || return 0
	chmod "$mode" "$file" 2>/dev/null || true
}

# Phase 1: If started as root, prepare /data ownership for PUID:PGID and immediately
# re-exec this script as the unprivileged runtime user. NEVER read or source secrets as root.
if [ "$(id -u)" = "0" ]; then
	if [ "${_0X40_DROPPED:-0}" = "1" ]; then
		echo "ERROR: privilege drop failed (still running as uid 0)" >&2
		exit 1
	fi

	safe_mkdir "$DATA_DIR"
	safe_mkdir "$STORAGE_DIR"
	safe_mkdir "$UPLOAD_DIR"
	if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ]; then
		safe_mkdir "$SQLITE_DIR"
	fi

	ensure_ownership "$DATA_DIR"
	ensure_ownership "$STORAGE_DIR"
	ensure_ownership "$UPLOAD_DIR"
	if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ]; then
		ensure_ownership "$SQLITE_DIR"
	fi
	ensure_file_ownership "$SECRETS_FILE"
	safe_chmod_file 600 "$SECRETS_FILE"
	ensure_file_ownership "$SQLITE_PATH"
	ensure_file_ownership "${SQLITE_PATH}-wal"
	ensure_file_ownership "${SQLITE_PATH}-shm"
	safe_chmod_file 600 "$SQLITE_PATH"
	safe_chmod_file 600 "${SQLITE_PATH}-wal"
	safe_chmod_file 600 "${SQLITE_PATH}-shm"
	safe_chmod_dir 700 "$DATA_DIR"
	safe_chmod_dir 700 "$STORAGE_DIR"
	safe_chmod_dir 700 "$UPLOAD_DIR"

	_0X40_DROPPED=1 exec su-exec "${PUID}:${PGID}" "$0" "$@"
fi

# Phase 2: Fail-closed verification of strictly unprivileged execution (uid != 0 and gid != 0).
if [ "$(id -u)" = "0" ] || [ "$(id -g)" = "0" ]; then
	echo "ERROR: refusing to run server as root (uid=$(id -u), gid=$(id -g))" >&2
	exit 1
fi
unset _0X40_DROPPED

# Keep umask 077 active through exec so SQLite DB/WAL/SHM and uploads are never world-readable.
umask 077

safe_mkdir "$DATA_DIR"
safe_mkdir "$STORAGE_DIR"
safe_mkdir "$UPLOAD_DIR"
if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ]; then
	safe_mkdir "$SQLITE_DIR"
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

rand_hex() {
	bytes="$1"
	if command -v openssl >/dev/null 2>&1; then
		openssl rand -hex "$bytes"
	else
		od -An -tx1 -N "$bytes" /dev/urandom | tr -d ' \n'
	fi
}

# Track generated secrets separately and NEVER write externally supplied env keys to disk.
generated_jwt=0
generated_enc=0
PERSIST_JWT_SECRET=""
PERSIST_ENCRYPTION_KEY=""

if [ -n "$ENV_JWT_SECRET" ]; then
	JWT_SECRET="$ENV_JWT_SECRET"
	PERSIST_JWT_SECRET="$FILE_JWT_SECRET"
elif [ -n "$FILE_JWT_SECRET" ]; then
	JWT_SECRET="$FILE_JWT_SECRET"
	PERSIST_JWT_SECRET="$FILE_JWT_SECRET"
else
	JWT_SECRET="$(rand_hex 48)"
	PERSIST_JWT_SECRET="$JWT_SECRET"
	generated_jwt=1
fi

if [ -n "$ENV_ENCRYPTION_KEY" ]; then
	ENCRYPTION_KEY="$ENV_ENCRYPTION_KEY"
	PERSIST_ENCRYPTION_KEY="$FILE_ENCRYPTION_KEY"
elif [ -n "$FILE_ENCRYPTION_KEY" ]; then
	ENCRYPTION_KEY="$FILE_ENCRYPTION_KEY"
	PERSIST_ENCRYPTION_KEY="$FILE_ENCRYPTION_KEY"
else
	ENCRYPTION_KEY="$(rand_hex 32)"
	PERSIST_ENCRYPTION_KEY="$ENCRYPTION_KEY"
	generated_enc=1
fi

if [ "$generated_jwt" -eq 1 ] || [ "$generated_enc" -eq 1 ]; then
	if [ -L "$SECRETS_FILE" ]; then
		echo "ERROR: refusing to overwrite symlink secrets file: ${SECRETS_FILE}" >&2
		exit 1
	fi
	tmp_file="$(mktemp "${DATA_DIR}/.0x40-secrets.env.tmp.XXXXXX")"
	{
		printf '# Auto-generated 0x40 Cloud AIO cryptographic secrets.\n'
		printf '# IMPORTANT: Back up this file alongside your /data volume to preserve access to encrypted files!\n'
		if [ -n "$PERSIST_JWT_SECRET" ]; then
			printf "JWT_SECRET='%s'\n" "$PERSIST_JWT_SECRET"
		fi
		if [ -n "$PERSIST_ENCRYPTION_KEY" ]; then
			printf "ENCRYPTION_KEY='%s'\n" "$PERSIST_ENCRYPTION_KEY"
		fi
	} > "$tmp_file"
	chmod 600 "$tmp_file"
	mv -f "$tmp_file" "$SECRETS_FILE"
	echo "✓ Generated persistent secrets in ${SECRETS_FILE} (chmod 600) — back up /data to preserve encrypted file access"
fi

export JWT_SECRET ENCRYPTION_KEY

safe_chmod_dir 700 "$DATA_DIR"
safe_chmod_dir 700 "$STORAGE_DIR"
safe_chmod_dir 700 "$UPLOAD_DIR"
safe_chmod_file 600 "$SQLITE_PATH"
safe_chmod_file 600 "${SQLITE_PATH}-wal"
safe_chmod_file 600 "${SQLITE_PATH}-shm"

exec /app/0x40-server "$@"
