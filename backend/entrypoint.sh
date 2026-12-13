#!/bin/sh
set -e

STORAGE_DIR="${STORAGE_PATH:-/app/storage}"
UPLOAD_DIR="${TEMP_UPLOAD_DIR:-/tmp/0x40-uploads}"

mkdir -p "$STORAGE_DIR" "$UPLOAD_DIR"
chown -R appuser:appuser "$STORAGE_DIR" "$UPLOAD_DIR"
chmod 700 "$STORAGE_DIR" "$UPLOAD_DIR"

exec su-exec appuser ./server
