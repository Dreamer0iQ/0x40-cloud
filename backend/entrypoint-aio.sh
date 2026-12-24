#!/bin/sh
set -e

# Keep umask 077 active before Phase 1 safe_mkdir and through exec so directories,
# secrets, SQLite DB/WAL/SHM, and uploads are never world-readable.
umask 077

strip_trailing_slashes() {
	p="$1"
	while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do
		p="${p%/}"
	done
	printf '%s' "$p"
}

DATA_DIR="$(strip_trailing_slashes "${DATA_DIR:-/data}")"
STORAGE_DIR="$(strip_trailing_slashes "${STORAGE_PATH:-${DATA_DIR}/storage}")"
UPLOAD_DIR="$(strip_trailing_slashes "${TEMP_UPLOAD_DIR:-${DATA_DIR}/tmp}")"
SQLITE_PATH="$(strip_trailing_slashes "${DB_SQLITE_PATH:-${DATA_DIR}/0x40.db}")"
SQLITE_DIR="$(strip_trailing_slashes "$(dirname "$SQLITE_PATH")")"
SECRETS_FILE="$(strip_trailing_slashes "${DATA_DIR}/.0x40-secrets.env")"

normalize_id() {
	name="$1"
	val="$2"
	case "$val" in
		''|0*|*[!0-9]*|???????????*)
			echo "Warning: invalid ${name}='${val}' (must be integer 1..2147483647 without leading zeros); falling back to 1000" >&2
			printf '1000'
			return 0
			;;
	esac
	if [ "${#val}" -eq 10 ]; then
		hi="${val%?????}"
		lo="1${val#?????}"
		if [ "$hi" -gt 21474 ] || { [ "$hi" -eq 21474 ] && [ "$lo" -gt 183647 ]; }; then
			echo "Warning: invalid ${name}='${val}' (exceeds 2147483647); falling back to 1000" >&2
			printf '1000'
			return 0
		fi
	fi
	printf '%s' "$val"
}

PUID="$(normalize_id "PUID" "${PUID:-1000}")"
PGID="$(normalize_id "PGID" "${PGID:-1000}")"

safe_mkdir() {
	dir="$(strip_trailing_slashes "$1")"
	[ -n "$dir" ] && [ "$dir" != "." ] || return 0
	if [ -L "$dir" ]; then
		echo "ERROR: refusing to use symlink directory: ${dir}" >&2
		exit 1
	fi
	mkdir -p "$dir"
}

ensure_ownership() {
	dir="$(strip_trailing_slashes "$1")"
	[ -d "$dir" ] && [ ! -L "$dir" ] || return 0
	current_owner="$(stat -c '%u:%g' "$dir" 2>/dev/null || echo '')"
	if [ "$current_owner" != "${PUID}:${PGID}" ]; then
		chown -Rh "${PUID}:${PGID}" "$dir"
	fi
}

ensure_file_ownership() {
	file="$(strip_trailing_slashes "$1")"
	[ -f "$file" ] && [ ! -L "$file" ] || return 0
	current_owner="$(stat -c '%u:%g' "$file" 2>/dev/null || echo '')"
	if [ "$current_owner" != "${PUID}:${PGID}" ]; then
		chown -h "${PUID}:${PGID}" "$file"
	fi
}

safe_chmod_dir() {
	mode="$1"
	dir="$(strip_trailing_slashes "$2")"
	[ -d "$dir" ] && [ ! -L "$dir" ] || return 0
	chmod "$mode" "$dir" 2>/dev/null || true
}

safe_chmod_file() {
	mode="$1"
	file="$(strip_trailing_slashes "$2")"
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
	if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ] && [ "$SQLITE_DIR" != "/" ]; then
		safe_mkdir "$SQLITE_DIR"
	fi

	# Apply restrictive modes before chown so Phase 1 (which drops CAP_FOWNER) can chmod
	# root-owned paths before handing ownership to PUID:PGID; Phase 2 re-applies chmod as owner.
	safe_chmod_dir 700 "$DATA_DIR"
	safe_chmod_dir 700 "$STORAGE_DIR"
	safe_chmod_dir 700 "$UPLOAD_DIR"
	if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ] && [ "$SQLITE_DIR" != "/" ]; then
		safe_chmod_dir 700 "$SQLITE_DIR"
	fi
	safe_chmod_file 600 "$SECRETS_FILE"
	safe_chmod_file 600 "$SQLITE_PATH"
	safe_chmod_file 600 "${SQLITE_PATH}-wal"
	safe_chmod_file 600 "${SQLITE_PATH}-shm"

	ensure_ownership "$DATA_DIR"
	ensure_ownership "$STORAGE_DIR"
	ensure_ownership "$UPLOAD_DIR"
	if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ] && [ "$SQLITE_DIR" != "/" ]; then
		ensure_ownership "$SQLITE_DIR"
	fi
	ensure_file_ownership "$SECRETS_FILE"
	ensure_file_ownership "$SQLITE_PATH"
	ensure_file_ownership "${SQLITE_PATH}-wal"
	ensure_file_ownership "${SQLITE_PATH}-shm"

	TMPDIR="$UPLOAD_DIR"
	export PUID PGID TMPDIR
	_0X40_DROPPED=1 exec su-exec "${PUID}:${PGID}" "$0" "$@"
fi

# Phase 2: Fail-closed verification of strictly unprivileged execution (uid != 0 and gid != 0).
if [ "$(id -u)" = "0" ] || [ "$(id -g)" = "0" ]; then
	echo "ERROR: refusing to run server as root (uid=$(id -u), gid=$(id -g))" >&2
	exit 1
fi
unset _0X40_DROPPED

safe_mkdir "$DATA_DIR"
safe_mkdir "$STORAGE_DIR"
safe_mkdir "$UPLOAD_DIR"
if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ] && [ "$SQLITE_DIR" != "/" ]; then
	safe_mkdir "$SQLITE_DIR"
fi

if [ -L "$SECRETS_FILE" ]; then
	echo "ERROR: refusing to read or overwrite symlink secrets file: ${SECRETS_FILE}" >&2
	exit 1
fi

# Enforce 0600 on existing secrets file as the file's owner (PUID:PGID) so missing
# CAP_FOWNER in Phase 1 can never leave a restored .0x40-secrets.env world-readable.
safe_chmod_file 600 "$SECRETS_FILE"

# Pure POSIX sh decoded-byte entropy check for a 64-char hex key:
# rejects all-zero keys and requires >= 4 distinct decoded byte values (matches backend, install.sh & management).
has_min_distinct_hex_bytes() {
	hex="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
	[ "${#hex}" -eq 64 ] || return 1
	case "$hex" in
		*[!0-9a-f]*) return 1 ;;
	esac
	rest="$hex"
	seen=":"
	count=0
	non_zero=0
	while [ -n "$rest" ]; do
		tail_rest="${rest#??}"
		byte="${rest%"$tail_rest"}"
		rest="$tail_rest"
		if [ "$byte" != "00" ]; then
			non_zero=1
		fi
		case "$seen" in
			*":${byte}:"*) ;;
			*)
				seen="${seen}${byte}:"
				count=$((count + 1))
				;;
		esac
	done
	[ "$non_zero" -eq 1 ] && [ "$count" -ge 4 ]
}

is_valid_encryption_key() {
	k="$1"
	case "$k" in
		''|\
		'0000000000000000000000000000000000000000000000000000000000000000'|\
		'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='|\
		'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'|\
		'12345678901234567890123456789012'|\
		'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6')
			return 1
			;;
	esac
	if printf '%s' "$k" | grep -Eq '^[0-9a-fA-F]{64}$'; then
		has_min_distinct_hex_bytes "$k"
		return $?
	fi
	if printf '%s' "$k" | grep -Eq '^[A-Za-z0-9+/]{43}=?$'; then
		padded="$k"
		if [ "${#padded}" -eq 43 ]; then
			padded="${padded}="
		fi
		if command -v base64 >/dev/null 2>&1 && command -v od >/dev/null 2>&1; then
			decoded_hex="$(printf '%s' "$padded" | base64 -d 2>/dev/null | od -v -An -tx1 2>/dev/null | tr -d '[:space:]' || true)"
			has_min_distinct_hex_bytes "$decoded_hex"
			return $?
		fi
		return 1
	fi
	return 1
}

# Strict non-executing KEY=VALUE reader (last-wins matching install.sh & Compose; never uses shell `.` / `source` / `eval`).
read_secret_kv() {
	file="$(strip_trailing_slashes "$1")"
	key="$2"
	[ -f "$file" ] && [ ! -L "$file" ] || return 0
	line="$(grep -E "^${key}=" "$file" 2>/dev/null | tail -n 1 || true)"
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
	if [ "$key" = "ENCRYPTION_KEY" ]; then
		if ! is_valid_encryption_key "$val"; then
			echo "Warning: ignoring malformed ${key} entry in ${file}" >&2
			return 0
		fi
	else
		# Strict allowlist matching hex/base64/URL-safe secret characters only
		# (length bounds checked in POSIX sh to stay within musl RE_DUP_MAX=255).
		if [ "${#val}" -lt 32 ] || [ "${#val}" -gt 512 ] || ! printf '%s' "$val" | grep -Eq '^[A-Za-z0-9+/=_-]+$'; then
			echo "Warning: ignoring malformed ${key} entry in ${file}" >&2
			return 0
		fi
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
		od -v -An -tx1 -N "$bytes" /dev/urandom | tr -d ' \n'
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
	# Fail closed if a secrets file or SQLite database already exists without a valid ENCRYPTION_KEY.
	# Silently generating a new master key would make existing encrypted data permanently unrecoverable.
	if [ -e "$SECRETS_FILE" ] || [ -e "$SQLITE_PATH" ]; then
		if [ -e "$SECRETS_FILE" ]; then
			echo "ERROR: ${SECRETS_FILE} already exists but ENCRYPTION_KEY is missing or malformed, and no external ENCRYPTION_KEY env var was supplied." >&2
		else
			echo "ERROR: existing database ${SQLITE_PATH} found without a valid ENCRYPTION_KEY in ${SECRETS_FILE} or environment." >&2
		fi
		echo "ERROR: refusing to generate a new ENCRYPTION_KEY to prevent permanent data lockout." >&2
		echo "ERROR: restore ${SECRETS_FILE} from backup or explicitly provide ENCRYPTION_KEY via environment variable." >&2
		exit 1
	fi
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

# Direct Go os.TempDir() / multipart temp files to persistent upload dir instead of 64 MiB /tmp tmpfs.
TMPDIR="$UPLOAD_DIR"
export JWT_SECRET ENCRYPTION_KEY TMPDIR

safe_chmod_dir 700 "$DATA_DIR"
safe_chmod_dir 700 "$STORAGE_DIR"
safe_chmod_dir 700 "$UPLOAD_DIR"
if [ -n "$SQLITE_DIR" ] && [ "$SQLITE_DIR" != "." ] && [ "$SQLITE_DIR" != "/" ]; then
	safe_chmod_dir 700 "$SQLITE_DIR"
fi
safe_chmod_file 600 "$SECRETS_FILE"
safe_chmod_file 600 "$SQLITE_PATH"
safe_chmod_file 600 "${SQLITE_PATH}-wal"
safe_chmod_file 600 "${SQLITE_PATH}-shm"

exec /app/0x40-server "$@"
