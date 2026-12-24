#!/bin/sh
set -e
umask 077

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

strip_trailing_slashes() {
	p="$1"
	while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do
		p="${p%/}"
	done
	printf '%s' "$p"
}

PUID="$(normalize_id "PUID" "${PUID:-1000}")"
PGID="$(normalize_id "PGID" "${PGID:-1000}")"

STORAGE_DIR="$(strip_trailing_slashes "${STORAGE_PATH:-/app/storage}")"
UPLOAD_DIR="$(strip_trailing_slashes "${TEMP_UPLOAD_DIR:-/tmp/0x40-uploads}")"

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

safe_chmod_dir() {
	mode="$1"
	dir="$(strip_trailing_slashes "$2")"
	[ -d "$dir" ] && [ ! -L "$dir" ] || return 0
	chmod "$mode" "$dir" 2>/dev/null || true
}

# Phase 1: If started as root, prepare data directories safely and drop privileges via su-exec.
if [ "$(id -u)" = "0" ]; then
	if [ "${_0X40_DROPPED:-0}" = "1" ]; then
		echo "ERROR: privilege drop failed (still running as uid 0)" >&2
		exit 1
	fi

	safe_mkdir "$STORAGE_DIR"
	safe_mkdir "$UPLOAD_DIR"

	# Apply mode before chown so Phase 1 (which drops CAP_FOWNER) can chmod root-owned paths
	# before handing ownership to PUID:PGID; Phase 2 re-applies chmod as the final owner.
	safe_chmod_dir 700 "$STORAGE_DIR"
	safe_chmod_dir 700 "$UPLOAD_DIR"
	ensure_ownership "$STORAGE_DIR"
	ensure_ownership "$UPLOAD_DIR"

	TMPDIR="$UPLOAD_DIR"
	export PUID PGID TMPDIR
	_0X40_DROPPED=1 exec su-exec "${PUID}:${PGID}" "$0" "$@"
fi

# Phase 2: Fail-closed verification that we are strictly non-root (uid != 0 and gid != 0).
if [ "$(id -u)" = "0" ] || [ "$(id -g)" = "0" ]; then
	echo "ERROR: refusing to run server as root (uid=$(id -u), gid=$(id -g))" >&2
	exit 1
fi
unset _0X40_DROPPED

safe_mkdir "$STORAGE_DIR"
safe_mkdir "$UPLOAD_DIR"
safe_chmod_dir 700 "$STORAGE_DIR"
safe_chmod_dir 700 "$UPLOAD_DIR"

# Direct Go os.TempDir() / multipart temp files to persistent upload dir instead of 64 MiB /tmp tmpfs.
TMPDIR="$UPLOAD_DIR"
export TMPDIR

exec /app/server "$@"
