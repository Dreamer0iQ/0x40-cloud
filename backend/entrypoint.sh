#!/bin/sh
set -e

PUID="${PUID:-1000}"
PGID="${PGID:-1000}"

case "$PUID" in
	''|*[!0-9]*) PUID=1000 ;;
esac
case "$PGID" in
	''|*[!0-9]*) PGID=1000 ;;
esac

STORAGE_DIR="${STORAGE_PATH:-/app/storage}"
UPLOAD_DIR="${TEMP_UPLOAD_DIR:-/tmp/0x40-uploads}"

mkdir -p "$STORAGE_DIR" "$UPLOAD_DIR"

ensure_ownership() {
	dir="$1"
	current_owner="$(stat -c '%u:%g' "$dir" 2>/dev/null || echo '')"
	if [ "$current_owner" != "${PUID}:${PGID}" ]; then
		chown -R "${PUID}:${PGID}" "$dir"
	fi
}

ensure_ownership "$STORAGE_DIR"
ensure_ownership "$UPLOAD_DIR"
chmod 700 "$STORAGE_DIR" "$UPLOAD_DIR" 2>/dev/null || true

exec su-exec "${PUID}:${PGID}" ./server
